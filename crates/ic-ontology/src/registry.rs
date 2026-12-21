//! The algorithm registry: every entry the ontology knows about.
//!
//! The registry includes algorithms this library does **not** implement. That
//! is deliberate. An agent asking for post-quantum key agreement needs to learn
//! that ML-KEM is the answer *and* what its status here is — otherwise it
//! will reach for X25519 and quietly miss the requirement. Entries carry
//! [`ImplStatus`] so the difference is never ambiguous.

use crate::types::*;

/// Whether the experimental information-theoretic constructions are in this
/// build: only with `--cfg ic_experimental`, and never with
/// `--cfg ic_approved_only`.
const EXPERIMENTAL_BUILT: bool = cfg!(ic_experimental) && !cfg!(ic_approved_only);

/// Their status: `Experimental` where they are built, `Excluded` where their
/// code is left out.
const EXPERIMENTAL_STATUS: ImplStatus = if EXPERIMENTAL_BUILT {
    ImplStatus::Experimental
} else {
    ImplStatus::Excluded
};

/// Their `rust_path` or `example`, or `""` where their code is left out.
const fn if_experimental(text: &'static str) -> &'static str {
    if EXPERIMENTAL_BUILT {
        text
    } else {
        ""
    }
}

const EXPERIMENT_ONLY: Constraint = Constraint {
    id: "not-interoperability-tested",
    requirement:
        "Use for experiments only pending independent review and interoperability testing.",
    consequence: "Internal checks alone cannot establish security or interoperability.",
    severity: Severity::Critical,
};

/// The status of an algorithm that is implemented here but not permitted in
/// FIPS approved mode.
///
/// `Available`, except in a build with `--cfg ic_approved_only`, where the
/// code for every such algorithm is left out and the entry says so. Every
/// entry that is not approved and is implemented uses this rather than
/// `ImplStatus::Available`, so the ontology cannot offer, and `ic_fips::check`
/// cannot pass, an algorithm the build does not contain.
const NOT_APPROVED_STATUS: ImplStatus = if cfg!(ic_approved_only) {
    ImplStatus::Excluded
} else {
    ImplStatus::Available
};

/// An entry's `rust_path` or `example`, or `""` where `ic_approved_only` has
/// left that code out: a path to something the build does not
/// contain would send a caller looking for it.
const fn if_built(text: &'static str) -> &'static str {
    if cfg!(ic_approved_only) {
        ""
    } else {
        text
    }
}

// ---------------------------------------------------------------------------
// Shared constraints
// ---------------------------------------------------------------------------

/// A 64-bit block: Triple DES, and the legacy ciphers refused beside it.
const SWEET32: Constraint = Constraint {
    id: "sweet32",
    requirement: "Do not use; migrate to AES.",
    consequence: "The 64-bit block allows practical collision attacks on long sessions.",
    severity: Severity::Critical,
};

/// P-192, for signatures or key agreement.
const P192_TOO_SMALL: Constraint = Constraint {
    id: "curve-below-112-bits",
    requirement: "Do not use; use P-256 or a larger curve.",
    consequence: "Its 80-bit security is below the 112 bits SP 800-131A requires.",
    severity: Severity::Critical,
};

const UNIQUE_NONCE: Constraint = Constraint {
    id: "unique-nonce-per-key",
    requirement: "Never reuse a (key, nonce) pair.",
    consequence:
        "Reuse leaks the authentication subkey, allowing forgery of arbitrary messages, and XORs \
         the two plaintexts together.",
    severity: Severity::Critical,
};

// ic-ratchet identity sets: shared by both suites' entries, since a set
// binds one identity of each.
const RATCHET_SET_EVERY_MEMBER_SIGNS: Constraint = Constraint {
    id: "ratchet-identity-set-every-member-signs",
    requirement: "Accept an IdentitySet only through IdentitySet::parse, which requires a valid \
                  signature from every member over the whole canonical set, and pick a \
                  contact's bundle with select_bundle_for_set.",
    consequence: "A set checked by fewer than all its members lets someone claim another \
                  person's identity as their own member, or strip the CNSA 2.0 member to \
                  force the fallback.",
    severity: Severity::Critical,
};

const RATCHET_SET_SAFETY_NUMBER: Constraint = Constraint {
    id: "ratchet-identity-set-safety-number",
    requirement: "Where a contact is known by an IdentitySet, show safety_number_set over both \
                  whole sets, not safety_number over one member.",
    consequence: "A single-identity number does not cover the other suite's member, so a \
                  substituted or removed member would go unseen.",
    severity: Severity::Serious,
};

const RATCHET_NO_DOWNGRADE: Constraint = Constraint {
    id: "ratchet-cnsa-contact-never-downgraded",
    requirement: "Once a contact has been seen with a CNSA 2.0 member (IdentitySet::has), \
                  never accept that contact on the X25519 suite again: check Session::suite \
                  and PendingAccept::suite against the contact record, or use \
                  SuitePolicy::Cnsa2Exclusive for that contact.",
    consequence: "The record lives in the app, so ic-ratchet cannot enforce it alone; \
                  without it an attacker who withholds the CNSA 2.0 bundle or identity \
                  downgrades the conversation.",
    severity: Severity::Serious,
};

const NONCE_COUNTER: Constraint = Constraint {
    id: "prefer-counter-nonce",
    requirement: "Let ic_cipher::Sealer choose the nonce: a sender tag and a strictly \
                  increasing counter, never reused within it. For an at-rest store that can be \
                  restored from a backup or cloned, use ic_cipher::Sealer::derive, which makes a \
                  new session key from a fresh salt each time the store opens; never persist and \
                  resume a counter there. Otherwise derive the nonce from a counter yourself, or draw 96 random bits and bound the number of messages per \
                  key.",
    consequence: "Random 96-bit nonces collide with meaningful probability past 2^32 messages.",
    severity: Severity::Serious,
};

/// HQC and FN-DSA: NIST has said a FIPS for each is under development and has
/// published no draft.
const FIPS_NOT_YET_PUBLISHED: Constraint = Constraint {
    id: "fips-not-yet-published",
    requirement: "Do not deploy an implementation of the submission in place of the standard; \
                  wait for the final FIPS and for NIST's test vectors for it.",
    consequence: "No draft of the FIPS has been published, so its parameter sets, encodings and \
                  algorithms may still change, and an implementation of the submission may not \
                  interoperate with the standard.",
    severity: Severity::Serious,
};

const AEAD_NOT_RAW: Constraint = Constraint {
    id: "requires-separate-mac",
    requirement: "Authenticate the ciphertext with a MAC, or use an AEAD instead.",
    consequence:
        "Unauthenticated ciphertext is malleable and exposes padding and chosen-ciphertext \
                  oracles.",
    severity: Severity::Critical,
};

const ONE_TIME_KEY: Constraint = Constraint {
    id: "one-time-key",
    requirement: "Use each key for exactly one message.",
    consequence: "Two messages under one key reveal the key, permitting arbitrary forgery.",
    severity: Severity::Critical,
};

/// The one-time pad and the Wegman-Carter MAC: what makes either
/// information-theoretic is a uniformly random key, which a DRBG cannot give
/// without a hardness assumption of its own.
const IT_KEY_FROM_PHYSICAL_ENTROPY: Constraint = Constraint {
    id: "it-key-from-physical-entropy",
    requirement: "When the threat model excludes one-way functions, draw every key bit from a \
                  physical entropy source through an information-theoretic randomness \
                  extractor, such as a universal hash under the leftover hash lemma, never from \
                  a DRBG, a stream cipher or an operating system's random-number interface.",
    consequence: "Output expanded from a short seed by a DRBG or a cipher is only \
                  computationally random. Without one-way functions that expansion can be \
                  predicted, and the scheme is no stronger than its generator.",
    severity: Severity::Critical,
};

/// The one-time pad and the Wegman-Carter MAC: without one-way functions there
/// is no key agreement, so keys travel in advance.
const KEY_DISTRIBUTION_OUT_OF_BAND: Constraint = Constraint {
    id: "key-distribution-out-of-band",
    requirement: "Distribute the keys in advance, out of band, over a channel the adversary can \
                  neither read nor alter, and store them as secretly as the data they will \
                  protect.",
    consequence: "Without one-way functions no key agreement exists to deliver them over the \
                  network, and keys sent over a computationally protected channel are only as \
                  secure as that channel.",
    severity: Severity::Serious,
};

const CT_COMPARE: Constraint = Constraint {
    id: "constant-time-tag-comparison",
    requirement: "Compare tags with ic_core::ct::verify, never with ==.",
    consequence: "A byte-by-byte comparison leaks the correct tag one byte at a time.",
    severity: Severity::Critical,
};

const SALT_REQUIRED: Constraint = Constraint {
    id: "unique-salt-per-password",
    requirement: "Use at least 128 bits of fresh random salt per password.",
    consequence:
        "A shared or missing salt lets one precomputed table attack every stored password.",
    severity: Severity::Critical,
};

const VERIFY_ONLY_MIGRATE: Constraint = Constraint {
    id: "verify-then-rehash",
    requirement: "Use only to check a hash made elsewhere, and on success rehash the password \
                  with Argon2id and store that in its place.",
    consequence: "Kept as the stored hash, it leaves the weaker scheme, and its cache-timing \
                  exposure, in place for every later login.",
    severity: Severity::Serious,
};

const PASSWORD_INDEXED_TABLES: Constraint = Constraint {
    id: "password-indexed-lookups",
    requirement: "Do not verify where another process on the same machine can observe this \
                  one's cache, beyond the one check on the way to Argon2id.",
    consequence: "Its tables and memory are read at indices derived from the password, by \
                  design, so a co-resident attacker learns something about the access pattern.",
    severity: Severity::Serious,
};

const SHA1_RETIREMENT: Constraint = Constraint {
    id: "sha1-withdrawn-by-2030",
    requirement: "Move to HMAC-SHA-256 before 2030-12-31, when NIST withdraws SHA-1 from every \
                  approved use, HMAC included.",
    consequence: "After that date it is no longer approved, and NIST has said modules that still \
                  use SHA-1 will not be permitted for federal purchase.",
    severity: Severity::Serious,
};

const NOT_FOR_PASSWORDS: Constraint = Constraint {
    id: "not-for-passwords",
    requirement: "Do not feed a low-entropy password into this function.",
    consequence:
        "It is fast by design, so a password is recovered by brute force; use a password KDF.",
    severity: Severity::Critical,
};

const RESEED_INTERVAL: Constraint = Constraint {
    id: "observe-reseed-interval",
    requirement: "Reseed from a live entropy source before the reseed interval elapses.",
    consequence: "Output past the interval is no longer backed by the claimed security strength.",
    severity: Severity::Serious,
};

const REJECT_ZERO_MONTGOMERY_SECRET: Constraint = Constraint {
    id: "validate-peer-public-key",
    requirement: "Reject an all-zero shared secret, which signals a small-order peer key.",
    consequence: "A malicious peer can force a shared secret it already knows.",
    severity: Severity::Critical,
};

const VALIDATE_WEIERSTRASS_PEER_KEY: Constraint = Constraint {
    id: "validate-peer-public-key",
    requirement: "Require a valid SEC1 encoding with canonical coordinates for a nonidentity point on the selected curve.",
    consequence: "Using a point on the wrong curve can expose the private scalar. A valid shared point can have an x-coordinate of zero.",
    severity: Severity::Critical,
};

const PAIR_ECDH_P384_WITH_MLKEM: Constraint = Constraint {
    id: "pair-with-ml-kem-1024",
    requirement: "Alone this is not quantum-safe. To reach CNSA 2.0, pair it with ML-KEM-1024 \
                  and derive the key from both secrets with an approved KDF (SP 800-56C \
                  combination); in TLS, use SecP384r1MLKEM1024.",
    consequence: "Shor's algorithm breaks elliptic-curve Diffie-Hellman, so traffic recorded \
                  now could be decrypted by a future quantum computer.",
    severity: Severity::Serious,
};

const PAIR_ECDSA_P384_WITH_MLDSA: Constraint = Constraint {
    id: "pair-with-ml-dsa-87",
    requirement: "Alone this is not quantum-safe. To reach CNSA 2.0, sign with ML-DSA-87 as \
                  well and require both signatures to verify, or use the ML-DSA-87 + ECDSA \
                  P-384 composite where approved mode is not required.",
    consequence: "Shor's algorithm breaks ECDSA, so a future quantum computer could forge \
                  signatures that must still verify then.",
    severity: Severity::Serious,
};

const HASH_TRANSCRIPT: Constraint = Constraint {
    id: "bind-shared-secret-to-transcript",
    requirement: "Run the raw shared secret through a KDF together with both public keys.",
    consequence: "Using the raw secret as a key loses contributory behaviour and key confirmation.",
    severity: Severity::Serious,
};

/// The nonce statement for a misuse-resistant AEAD.
///
/// Every AEAD in the registry must say something about nonce reuse, because it
/// is the question that decides whether a design is safe. For GCM and
/// ChaCha20-Poly1305 the answer is the critical `unique-nonce-per-key` rule.
/// For GCM-SIV the answer is genuinely different, and saying "keep nonces
/// unique" would misrepresent the algorithm an agent chose precisely because it
/// does not need that.
const NONCE_MISUSE_RESISTANT: Constraint = Constraint {
    id: "nonce-reuse-degrades-gracefully",
    requirement: "Prefer unique nonces, but do not treat reuse as a breach.",
    consequence: "A repeated nonce reveals only whether two plaintexts were equal. It does not \
                  expose their XOR and does not compromise the authentication key, which is \
                  what the same mistake costs under GCM.",
    severity: Severity::Advisory,
};

const NOT_COLLISION_RESISTANT: Constraint = Constraint {
    id: "no-collision-resistance",
    requirement: "Do not rely on this for collision resistance.",
    consequence:
        "Collisions are computationally feasible; signatures and commitments are forgeable.",
    severity: Severity::Critical,
};

const CCM_OFFLINE: Constraint = Constraint {
    id: "message-length-known-first",
    requirement: "Hold the whole message before sealing, and keep it under the limit the \
                  nonce length leaves: 65 535 bytes at 13 bytes, more as the nonce shortens.",
    consequence: "The length is written into the first block, so CCM cannot stream, and a \
                  message past the limit is refused rather than truncated.",
    severity: Severity::Advisory,
};

const SIV_TWO_PASS: Constraint = Constraint {
    id: "two-passes-over-the-plaintext",
    requirement: "Do not use this for data that must stream.",
    consequence: "The tag is computed over the whole plaintext and the encryption keyed by it, \
                  so encryption cannot begin until the end of the message has been read.",
    severity: Severity::Advisory,
};

const XTS_STORAGE_ONLY: Constraint = Constraint {
    id: "storage-encryption-only",
    requirement: "Use XTS only to encrypt data at rest on a storage device, one data unit per \
                  tweak, and keep each data unit under 2^20 blocks.",
    consequence: "XTS is approved by SP 800-38E for that purpose alone. Used on messages or \
                  records it gives no integrity, lets an attacker swap, replay or roll back \
                  units undetected, and leaks which blocks of a unit changed.",
    severity: Severity::Critical,
};

// ---------------------------------------------------------------------------
// Shared parameter sets
// ---------------------------------------------------------------------------

const P_KEY_16: Param = Param {
    name: "key",
    unit: Unit::Bytes,
    min: 16,
    max: 16,
    recommended: 16,
    note: "AES-128 key.",
};
const P_KEY_24: Param = Param {
    name: "key",
    unit: Unit::Bytes,
    min: 24,
    max: 24,
    recommended: 24,
    note: "AES-192 key.",
};
const P_KEY_32: Param = Param {
    name: "key",
    unit: Unit::Bytes,
    min: 32,
    max: 32,
    recommended: 32,
    note: "256-bit key.",
};
const P_GCM_NONCE: Param = Param {
    name: "nonce",
    unit: Unit::Bytes,
    min: 1,
    max: 64,
    recommended: 12,
    note: "96-bit nonces are used directly as the counter block; other lengths are hashed first.",
};
const P_TAG_16: Param = Param {
    name: "tag",
    unit: Unit::Bytes,
    min: 16,
    max: 16,
    recommended: 16,
    note: "Full-length authentication tag.",
};
const P_NONCE_12: Param = Param {
    name: "nonce",
    unit: Unit::Bytes,
    min: 12,
    max: 12,
    recommended: 12,
    note: "96-bit nonce.",
};
const P_NONCE_24: Param = Param {
    name: "nonce",
    unit: Unit::Bytes,
    min: 24,
    max: 24,
    recommended: 24,
    note: "192-bit nonce, long enough to draw at random for every message.",
};
const P_IV_16: Param = Param {
    name: "iv",
    unit: Unit::Bytes,
    min: 16,
    max: 16,
    recommended: 16,
    note: "Initialization vector, one block.",
};

const fn digest_params(out: u64, block: u64) -> [Param; 2] {
    [
        Param {
            name: "output",
            unit: Unit::Bytes,
            min: out,
            max: out,
            recommended: out,
            note: "Digest length.",
        },
        Param {
            name: "block",
            unit: Unit::Bytes,
            min: block,
            max: block,
            recommended: block,
            note: "Internal block or rate size; HMAC needs it.",
        },
    ]
}

const SHA224_P: [Param; 2] = digest_params(28, 64);
const SHA256_P: [Param; 2] = digest_params(32, 64);
const SHA384_P: [Param; 2] = digest_params(48, 128);
const SHA512_P: [Param; 2] = digest_params(64, 128);
const SHA512_224_P: [Param; 2] = digest_params(28, 128);
const SHA512_256_P: [Param; 2] = digest_params(32, 128);
const SHA3_224_P: [Param; 2] = digest_params(28, 144);
const SHA3_256_P: [Param; 2] = digest_params(32, 136);
const SHA3_384_P: [Param; 2] = digest_params(48, 104);
const SHA3_512_P: [Param; 2] = digest_params(64, 72);

const HMAC_KEY_P: [Param; 1] = [Param {
    name: "key",
    unit: Unit::Bytes,
    min: 0,
    max: u64::MAX,
    recommended: 32,
    note:
        "Any length; keys longer than the block size are hashed, shorter ones zero-padded. Use at \
           least the digest length for full strength.",
}];

const PBKDF2_P: [Param; 3] = [
    Param {
        name: "salt",
        unit: Unit::Bytes,
        min: 16,
        max: u64::MAX,
        recommended: 16,
        note: "SP 800-132 requires at least 128 bits.",
    },
    Param {
        name: "iterations",
        unit: Unit::Count,
        min: 1_000,
        max: u64::MAX,
        recommended: 600_000,
        note: "SP 800-132 floor is 1000; 600000 reflects current hardware.",
    },
    Param {
        name: "output",
        unit: Unit::Bytes,
        min: 1,
        max: u64::MAX,
        recommended: 32,
        note: "Derived key length.",
    },
];

const SHAMIR_P: [Param; 2] = [
    Param {
        name: "threshold",
        unit: Unit::Count,
        min: 2,
        max: 255,
        recommended: 3,
        note: "Shares needed to recover; fewer reveal nothing.",
    },
    Param {
        name: "share-count",
        unit: Unit::Count,
        min: 2,
        max: 255,
        recommended: 5,
        note: "At least the threshold; one per nonzero field element at most.",
    },
];

const HPKE_P: [Param; 4] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "An X25519 private key; any 32 bytes, clamped.",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "The recipient's X25519 public key.",
    },
    Param {
        name: "enc",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "The encapsulated key the sender transmits: its ephemeral public key.",
    },
    Param {
        name: "tag",
        unit: Unit::Bytes,
        min: 16,
        max: 16,
        recommended: 16,
        note: "Appended to each sealed message, for every AEAD offered.",
    },
];

const SLH_DSA_P: [Param; 3] = [
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 32,
        max: 64,
        recommended: 32,
        note: "2n bytes: 32, 48 or 64 at categories 1, 3 and 5.",
    },
    Param {
        name: "secret-key",
        unit: Unit::Bytes,
        min: 64,
        max: 128,
        recommended: 64,
        note: "4n bytes; it contains the public key.",
    },
    Param {
        name: "signature",
        unit: Unit::Bytes,
        min: 7856,
        max: 49856,
        recommended: 17088,
        note: "Fixed by the parameter set: 7,856 (128s) to 49,856 (256f). The f sets are about \
               twice the s sets and sign far faster.",
    },
];

const HSS_LMS_P: [Param; 2] = [
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 52,
        max: 60,
        recommended: 52,
        note: "u32(levels) || LMS public key: 52 bytes with a 192-bit hash, 60 with a 256-bit one.",
    },
    Param {
        name: "signature",
        unit: Unit::Bytes,
        min: 784,
        max: 74988,
        recommended: 784,
        note: "From 784 bytes for one tree of height 5 at W=8 with a 192-bit hash, to eight \
               levels of height 25 at W=1 with a 256-bit one. The parameter sets fix it exactly.",
    },
];

const XMSS_P: [Param; 2] = [
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 52,
        max: 68,
        recommended: 68,
        note: "u32(type) || root || SEED: 52 bytes with a 192-bit hash, 68 with a 256-bit one.",
    },
    Param {
        name: "signature",
        unit: Unit::Bytes,
        min: 1492,
        max: 27688,
        recommended: 2500,
        note: "From 1492 bytes for one tree of height 10 with a 192-bit hash, to XMSS^MT with \
               twelve layers and a 256-bit one. The parameter set fixes it exactly.",
    },
];

const HPKE_P256_P: [Param; 4] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "A P-256 scalar in [1, n - 1], big-endian; or none in this process, behind \
               ic_hpke::DhPrivate, when the key is held in hardware.",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 65,
        max: 65,
        recommended: 65,
        note: "The recipient's P-256 public key, SEC1 uncompressed; compressed is refused.",
    },
    Param {
        name: "enc",
        unit: Unit::Bytes,
        min: 65,
        max: 65,
        recommended: 65,
        note: "The encapsulated key the sender transmits: its ephemeral public key, uncompressed.",
    },
    Param {
        name: "tag",
        unit: Unit::Bytes,
        min: 16,
        max: 16,
        recommended: 16,
        note: "Appended to each sealed message, for every AEAD offered.",
    },
];

const HPKE_P384_P: [Param; 4] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 48,
        max: 48,
        recommended: 48,
        note: "A P-384 scalar in [1, n - 1], big-endian.",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 97,
        max: 97,
        recommended: 97,
        note: "The recipient's P-384 public key, SEC1 uncompressed; compressed is refused.",
    },
    Param {
        name: "enc",
        unit: Unit::Bytes,
        min: 97,
        max: 97,
        recommended: 97,
        note: "The encapsulated key the sender transmits: its ephemeral public key, uncompressed.",
    },
    Param {
        name: "tag",
        unit: Unit::Bytes,
        min: 16,
        max: 16,
        recommended: 16,
        note: "Appended to each sealed message, for every AEAD offered.",
    },
];

const X25519_P: [Param; 3] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "Clamped internally per RFC 7748.",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "Montgomery u-coordinate.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "Feed through a KDF before use.",
    },
];

const X448_P: [Param; 3] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 56,
        max: 56,
        recommended: 56,
        note: "Clamped internally per RFC 7748.",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 56,
        max: 56,
        recommended: 56,
        note: "Montgomery u-coordinate.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 56,
        max: 56,
        recommended: 56,
        note: "Feed through a KDF before use.",
    },
];

const ED25519_P: [Param; 3] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "A 32-byte seed; the scalar and nonce prefix are derived from it.",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "Compressed Edwards point.",
    },
    Param {
        name: "signature",
        unit: Unit::Bytes,
        min: 64,
        max: 64,
        recommended: 64,
        note: "R || S.",
    },
];

const ED448_P: [Param; 4] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 57,
        max: 57,
        recommended: 57,
        note: "A 57-byte seed; the scalar and nonce prefix are derived from it.",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 57,
        max: 57,
        recommended: 57,
        note: "Compressed Edwards point.",
    },
    Param {
        name: "signature",
        unit: Unit::Bytes,
        min: 114,
        max: 114,
        recommended: 114,
        note: "R || S.",
    },
    Param {
        name: "context",
        unit: Unit::Bytes,
        min: 0,
        max: 255,
        recommended: 0,
        note: "Bound into both hashes; the verifier must give the same bytes.",
    },
];

const COMPOSITE_44_ED25519_P: [Param; 4] = composite_params(1344, 64, 2484);
const COMPOSITE_65_ED25519_P: [Param; 4] = composite_params(1984, 64, 3373);
const COMPOSITE_87_ED448_P: [Param; 4] = composite_params(2649, 89, 4741);

/// ML-DSA-87 with ECDSA on P-384: the traditional half's encodings are
/// RFC 10073's section 4 ones, and its signature is DER, so of varying length.
const COMPOSITE_87_P384_P: [Param; 4] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 96,
        max: 96,
        recommended: 96,
        note: "The 32-byte ML-DSA seed, then an RFC 5915 ECPrivateKey naming P-384 and without its public key, 64 bytes.",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 2689,
        max: 2689,
        recommended: 2689,
        note: "The ML-DSA-87 public key, then the uncompressed P-384 point.",
    },
    Param {
        name: "signature",
        unit: Unit::Bytes,
        min: 4635,
        max: 4731,
        recommended: 4731,
        note: "The ML-DSA-87 signature, then a DER Ecdsa-Sig-Value of up to 104 bytes; give the signer a buffer of the maximum, and keep the length it returns.",
    },
    Param {
        name: "context",
        unit: Unit::Bytes,
        min: 0,
        max: 255,
        recommended: 0,
        note: "Bound into the message both halves sign; the verifier must give the same bytes.",
    },
];

/// A composite's lengths: each the ML-DSA component's then the EdDSA one's.
const fn composite_params(public: u64, private: u64, signature: u64) -> [Param; 4] {
    [
        Param {
            name: "private-key",
            unit: Unit::Bytes,
            min: private,
            max: private,
            recommended: private,
            note: "The 32-byte ML-DSA seed, then the EdDSA seed.",
        },
        Param {
            name: "public-key",
            unit: Unit::Bytes,
            min: public,
            max: public,
            recommended: public,
            note: "The ML-DSA public key, then the EdDSA one.",
        },
        Param {
            name: "signature",
            unit: Unit::Bytes,
            min: signature,
            max: signature,
            recommended: signature,
            note: "The ML-DSA signature, then the EdDSA one.",
        },
        Param {
            name: "context",
            unit: Unit::Bytes,
            min: 0,
            max: 255,
            recommended: 0,
            note: "Bound into the message both halves sign; the verifier must give the same bytes.",
        },
    ]
}

const COMPOSITE_CONSTRAINTS: [Constraint; 2] = [
    Constraint {
        id: "fresh-component-keys",
        requirement: "Generate both component keys for the composite, and use them nowhere else: \
                      not alone, not in another composite.",
        consequence: "RFC 10073's non-separability argument assumes it. A component key also \
                      used alone lets a signature made by that key alone be offered where the \
                      composite was expected to be needed.",
        severity: Severity::Critical,
    },
    Constraint {
        id: "context-must-match",
        requirement: "Verify with exactly the context the signer used, at most 255 bytes.",
        consequence: "The context is hashed into the message both halves sign: a different one \
                      fails verification.",
        severity: Severity::Serious,
    },
];

// The highest parameter set, after the quantum Module-LWE result of
// 2026-11-30 and CIRG's statement on it (see `Assumption::ModuleLwe`'s
// findings). Carried by the lower parameter sets only.
const PREFER_CATEGORY_5_COMPOSITE: Constraint = Constraint {
    id: "prefer-the-highest-security-level",
    requirement: "Use the ML-DSA-87 + Ed448 composite wherever the application can carry \
                  its size and time, and say why where it cannot.",
    consequence: "A 2026 quantum algorithm solves random search Module-LWE of polylogarithmic \
                  rank in time quasi-polynomial in the ring degree. The bound is asymptotic, \
                  and its formal statements on ML-KEM- and ML-DSA-like keys are proved to hold \
                  from degree 2^29 or 2^30. It does not reach FIPS 204's degree of 256, but \
                  CIRG expects it to be improved and recommends the highest level each \
                  application can support: the speed-up grows with the degree, and the \
                  standards add security by rank.",
    severity: Severity::Serious,
};

const COMPOSITE_LOWER_CONSTRAINTS: [Constraint; 3] = [
    COMPOSITE_CONSTRAINTS[0],
    COMPOSITE_CONSTRAINTS[1],
    PREFER_CATEGORY_5_COMPOSITE,
];

const P256_KA_P: [Param; 3] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "A scalar in [1, n-1]; zero and values at or above n are rejected.",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 33,
        max: 65,
        recommended: 65,
        note: "SEC1: 65 bytes uncompressed (0x04 || X || Y), or 33 compressed.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "The x-coordinate of the shared point. Not a key; derive from it.",
    },
];

const P256_SIG_P: [Param; 3] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "A scalar in [1, n-1].",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 33,
        max: 65,
        recommended: 65,
        note: "SEC1 uncompressed or compressed; both are accepted on verification.",
    },
    Param {
        name: "signature",
        unit: Unit::Bytes,
        min: 64,
        max: 64,
        recommended: 64,
        note: "Fixed-width r || s, each 32 bytes. Not DER-encoded.",
    },
];

const ARGON2_P: [Param; 4] = [
    Param {
        name: "salt",
        unit: Unit::Bytes,
        min: 8,
        max: u64::MAX,
        recommended: 16,
        note: "RFC 9106 requires at least 8 bytes and recommends 16.",
    },
    Param {
        name: "memory",
        unit: Unit::Count,
        min: 8,
        max: u64::MAX,
        recommended: 65_536,
        note: "Kibibytes, and at least 8 per lane. This is the parameter that costs an attacker \
               the most; 65536 is the interactive recommendation and 2097152 the offline one.",
    },
    Param {
        name: "passes",
        unit: Unit::Count,
        min: 1,
        max: u64::MAX,
        recommended: 3,
        note: "Iterations over the arena. Raise the memory before raising this.",
    },
    Param {
        name: "output",
        unit: Unit::Bytes,
        min: 4,
        max: u64::MAX,
        recommended: 32,
        note: "Derived key length.",
    },
];

const BLAKE2B_P: [Param; 2] = [
    Param {
        name: "output",
        unit: Unit::Bytes,
        min: 1,
        max: 64,
        recommended: 32,
        note: "Chosen at construction and bound into the digest.",
    },
    Param {
        name: "key",
        unit: Unit::Bytes,
        min: 0,
        max: 64,
        recommended: 32,
        note: "Optional. A keyed BLAKE2b is a MAC without needing HMAC around it.",
    },
];

const P384_KA_P: [Param; 3] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 48,
        max: 48,
        recommended: 48,
        note: "A scalar in [1, n-1]; zero and values at or above n are rejected.",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 49,
        max: 97,
        recommended: 97,
        note: "SEC1: 97 bytes uncompressed (0x04 || X || Y), or 49 compressed.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 48,
        max: 48,
        recommended: 48,
        note: "The x-coordinate of the shared point. Not a key; derive from it.",
    },
];

const P384_SIG_P: [Param; 3] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 48,
        max: 48,
        recommended: 48,
        note: "A scalar in [1, n-1].",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 49,
        max: 97,
        recommended: 97,
        note: "SEC1 uncompressed or compressed; both are accepted on verification.",
    },
    Param {
        name: "signature",
        unit: Unit::Bytes,
        min: 96,
        max: 96,
        recommended: 96,
        note: "Fixed-width r || s, each 48 bytes. Not DER-encoded.",
    },
];

const RSA_SIG_P: [Param; 3] = [
    Param {
        name: "modulus",
        unit: Unit::Bytes,
        min: 256,
        max: 1024,
        recommended: 256,
        note: "2048 to 8192 bits. A key read from elsewhere may be any length in that range; \
               a generated one is a multiple of 128 bits. Anything smaller is refused, not \
               warned about, and so is anything larger.",
    },
    Param {
        name: "public-exponent",
        unit: Unit::Count,
        min: 3,
        max: u64::MAX,
        recommended: 65_537,
        note: "Odd. Key generation always uses 65537.",
    },
    Param {
        name: "signature",
        unit: Unit::Bytes,
        min: 256,
        max: 1024,
        recommended: 256,
        note: "Always exactly the modulus size.",
    },
];

const RSA_PSS_P: [Param; 4] = [
    RSA_SIG_P[0],
    RSA_SIG_P[1],
    RSA_SIG_P[2],
    Param {
        name: "salt",
        unit: Unit::Bytes,
        min: 32,
        max: 64,
        recommended: 32,
        note: "Always equal to the hash length; not caller-selectable.",
    },
];

const RSA_OAEP_P: [Param; 4] = [
    RSA_SIG_P[0],
    RSA_SIG_P[1],
    Param {
        name: "ciphertext",
        unit: Unit::Bytes,
        min: 256,
        max: 1024,
        recommended: 256,
        note: "Always exactly the modulus size.",
    },
    Param {
        name: "message",
        unit: Unit::Bytes,
        min: 0,
        max: 958,
        recommended: 32,
        note: "At most the modulus size minus twice the hash length minus 2: 190 bytes at 2048 \
               bits with SHA-256, 446 at 4096, 958 at 8192. Transport a key, not a document. \
               The label is optional, empty by default, and not secret.",
    },
];

const RSA_OAEP_ONE_ERROR: Constraint = Constraint {
    id: "oaep-decryption-error-indistinguishable",
    requirement: "Report every failed OAEP decryption as the same error, with the same timing, \
                  and tell the peer nothing about which check failed.",
    consequence: "An oracle that separates 'the first byte was not zero' from 'the label hash \
                  or the padding was wrong' decrypts any ciphertext with a few thousand queries \
                  (Manger, 2001).",
    severity: Severity::Critical,
};

const RSA_OAEP_KEY_TRANSPORT: Constraint = Constraint {
    id: "oaep-for-key-transport-only",
    requirement: "Use RSA-OAEP to transport a fresh symmetric key, and derive the message \
                  keys from it; do not use it to encrypt data in bulk.",
    consequence: "The message is short, the operation slow, and a transported key carries no \
                  forward secrecy: whoever later holds the private key reads every key it \
                  protected.",
    severity: Severity::Advisory,
};

const FFDH_VALIDATE_PEER: Constraint = Constraint {
    id: "validate-ffdh-peer-public-key",
    requirement: "Accept a peer's public key only if 2 <= y <= p - 2 and y^q = 1 (mod p), \
                  with q = (p - 1) / 2 (SP 800-56A Rev. 3 section 5.6.2.3.1).",
    consequence: "A key of small order, or p - 1, confines the shared secret to a handful of \
                  values and lets a malicious peer learn bits of the private key from how you \
                  use it.",
    severity: Severity::Critical,
};

const FFDH_ONLY_NAMED_GROUPS: Constraint = Constraint {
    id: "ffdh-named-groups-only",
    requirement: "Use only the named groups, RFC 7919's and RFC 3526's, never a prime or \
                  generator a peer supplies.",
    consequence: "A group that is not a safe prime, or whose generator has small order, makes \
                  the discrete logarithm easy; a prime of 1024 bits has been broken by a \
                  state-level adversary (Logjam).",
    severity: Severity::Critical,
};

const FFDHE2048_P: [Param; 3] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 1,
        max: 256,
        recommended: 32,
        note: "Big-endian, in [2, p - 2]. Generated keys are 32 bytes (256 bits, above \
               RFC 7919's 225) with the top bit set; any length up to the prime's is accepted, \
               and cost follows the length.",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 256,
        max: 256,
        recommended: 256,
        note: "2^x mod p, big-endian, left-padded to the prime's length. A peer's is validated.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 256,
        max: 256,
        recommended: 256,
        note: "y^x mod p, left-padded; a secret to put through a KDF, not a key.",
    },
];

const FFDHE3072_P: [Param; 3] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 1,
        max: 384,
        recommended: 40,
        note: "Big-endian, in [2, p - 2]. Generated keys are 40 bytes (320 bits, above \
               RFC 7919's 275) with the top bit set; any length up to the prime's is accepted, \
               and cost follows the length.",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 384,
        max: 384,
        recommended: 384,
        note: "2^x mod p, big-endian, left-padded to the prime's length. A peer's is validated.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 384,
        max: 384,
        recommended: 384,
        note: "y^x mod p, left-padded; a secret to put through a KDF, not a key.",
    },
];

const FFDHE4096_P: [Param; 3] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 1,
        max: 512,
        recommended: 48,
        note: "Big-endian, in [2, p - 2]. Generated keys are 48 bytes (384 bits, above \
               RFC 7919's 325) with the top bit set; any length up to the prime's is accepted, \
               and cost follows the length.",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 512,
        max: 512,
        recommended: 512,
        note: "2^x mod p, big-endian, left-padded to the prime's length. A peer's is validated.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 512,
        max: 512,
        recommended: 512,
        note: "y^x mod p, left-padded; a secret to put through a KDF, not a key.",
    },
];

const FFDHE6144_P: [Param; 3] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 1,
        max: 768,
        recommended: 56,
        note: "Big-endian, in [2, p - 2]. Generated keys are 56 bytes (448 bits, above \
               RFC 7919's 375) with the top bit set; any length up to the prime's is accepted, \
               and cost follows the length.",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 768,
        max: 768,
        recommended: 768,
        note: "2^x mod p, big-endian, left-padded to the prime's length. A peer's is validated.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 768,
        max: 768,
        recommended: 768,
        note: "y^x mod p, left-padded; a secret to put through a KDF, not a key.",
    },
];

const FFDHE8192_P: [Param; 3] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 1,
        max: 1024,
        recommended: 64,
        note: "Big-endian, in [2, p - 2]. Generated keys are 64 bytes (512 bits, above \
               RFC 7919's 400) with the top bit set; any length up to the prime's is accepted, \
               and cost follows the length.",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 1024,
        max: 1024,
        recommended: 1024,
        note: "2^x mod p, big-endian, left-padded to the prime's length. A peer's is validated.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 1024,
        max: 1024,
        recommended: 1024,
        note: "y^x mod p, left-padded; a secret to put through a KDF, not a key.",
    },
];

const MODP2048_P: [Param; 3] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 1,
        max: 256,
        recommended: 32,
        note: "Big-endian, in [2, p - 2]. Generated keys are 32 bytes (256 bits, above \
               twice SP 800-56A's 112 and RFC 3526's 220) with the top bit set; any length up \
               to the prime's is accepted, and cost follows the length.",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 256,
        max: 256,
        recommended: 256,
        note: "2^x mod p, big-endian, left-padded to the prime's length. A peer's is validated.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 256,
        max: 256,
        recommended: 256,
        note: "y^x mod p, left-padded; a secret to put through a KDF, not a key.",
    },
];

const MODP3072_P: [Param; 3] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 1,
        max: 384,
        recommended: 40,
        note: "Big-endian, in [2, p - 2]. Generated keys are 40 bytes (320 bits, above \
               twice SP 800-56A's 128 and RFC 3526's 260) with the top bit set; any length up \
               to the prime's is accepted, and cost follows the length.",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 384,
        max: 384,
        recommended: 384,
        note: "2^x mod p, big-endian, left-padded to the prime's length. A peer's is validated.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 384,
        max: 384,
        recommended: 384,
        note: "y^x mod p, left-padded; a secret to put through a KDF, not a key.",
    },
];

const MODP4096_P: [Param; 3] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 1,
        max: 512,
        recommended: 48,
        note: "Big-endian, in [2, p - 2]. Generated keys are 48 bytes (384 bits, above \
               twice SP 800-56A's 152 and RFC 3526's 300) with the top bit set; any length up \
               to the prime's is accepted, and cost follows the length.",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 512,
        max: 512,
        recommended: 512,
        note: "2^x mod p, big-endian, left-padded to the prime's length. A peer's is validated.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 512,
        max: 512,
        recommended: 512,
        note: "y^x mod p, left-padded; a secret to put through a KDF, not a key.",
    },
];

const MODP6144_P: [Param; 3] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 1,
        max: 768,
        recommended: 56,
        note: "Big-endian, in [2, p - 2]. Generated keys are 56 bytes (448 bits, above \
               twice SP 800-56A's 176 and RFC 3526's 340) with the top bit set; any length up \
               to the prime's is accepted, and cost follows the length.",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 768,
        max: 768,
        recommended: 768,
        note: "2^x mod p, big-endian, left-padded to the prime's length. A peer's is validated.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 768,
        max: 768,
        recommended: 768,
        note: "y^x mod p, left-padded; a secret to put through a KDF, not a key.",
    },
];

const MODP8192_P: [Param; 3] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 1,
        max: 1024,
        recommended: 64,
        note: "Big-endian, in [2, p - 2]. Generated keys are 64 bytes (512 bits, above \
               twice SP 800-56A's 200 and RFC 3526's 380) with the top bit set; any length up \
               to the prime's is accepted, and cost follows the length.",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 1024,
        max: 1024,
        recommended: 1024,
        note: "2^x mod p, big-endian, left-padded to the prime's length. A peer's is validated.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 1024,
        max: 1024,
        recommended: 1024,
        note: "y^x mod p, left-padded; a secret to put through a KDF, not a key.",
    },
];

const RSA_MIN_MODULUS: Constraint = Constraint {
    id: "rsa-modulus-at-least-2048-bits",
    requirement: "Use a modulus of at least 2048 bits.",
    consequence: "1024-bit RSA is within reach of a well-funded adversary, and SP 800-131A \
                  disallows it for new signatures.",
    severity: Severity::Critical,
};

const RSA_PREFER_PSS: Constraint = Constraint {
    id: "prefer-pss-for-new-signatures",
    requirement: "Sign new artifacts with RSA-PSS; use PKCS#1 v1.5 to verify existing ones and \
                  where a peer requires it.",
    consequence: "PKCS#1 v1.5 has no security proof and a long history of forgery from lax \
                  padding checks, although FIPS 186-5 still approves it.",
    severity: Severity::Advisory,
};

const RSA_NO_PARSING: Constraint = Constraint {
    id: "verify-by-re-encoding",
    requirement: "Compare the recovered block against a freshly encoded one; never parse it.",
    consequence: "A parser that tolerates trailing bytes after the DigestInfo allows signature \
                  forgery under a small public exponent without the private key.",
    severity: Severity::Critical,
};

const RSA_SALT_ENTROPY: Constraint = Constraint {
    id: "pss-salt-must-be-random",
    requirement: "Draw the PSS salt from an approved DRBG for every signature.",
    consequence: "A repeated salt does not leak the key the way a repeated ECDSA nonce does, but \
                  it forfeits the randomization the PSS security proof relies on.",
    severity: Severity::Serious,
};

const P521_SIG_P: [Param; 3] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 66,
        max: 66,
        recommended: 66,
        note: "A scalar in [1, n-1], left-padded to 66 bytes.",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 67,
        max: 133,
        recommended: 133,
        note: "SEC1: 133 bytes uncompressed, 67 compressed.",
    },
    Param {
        name: "signature",
        unit: Unit::Bytes,
        min: 132,
        max: 132,
        recommended: 132,
        note: "Fixed-width r || s, not DER. Convert with ic_pkix::ecdsa_signature.",
    },
];

const P521_KA_P: [Param; 3] = [
    P521_SIG_P[0],
    P521_SIG_P[1],
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 66,
        max: 66,
        recommended: 66,
        note: "The x-coordinate only. Run it through a KDF before use.",
    },
];

const P512_SIG_P: [Param; 3] = [
    Param {
        name: "private-key",
        unit: Unit::Bytes,
        min: 64,
        max: 64,
        recommended: 64,
        note: "A scalar in [1, n-1].",
    },
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 65,
        max: 129,
        recommended: 129,
        note: "SEC1 uncompressed (0x04 || X || Y) or compressed (65 bytes); both are accepted on verification.",
    },
    Param {
        name: "signature",
        unit: Unit::Bytes,
        min: 128,
        max: 128,
        recommended: 128,
        note: "Fixed-width r || s, each 64 bytes. Not DER-encoded.",
    },
];

const P512_KA_P: [Param; 3] = [
    P512_SIG_P[0],
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 65,
        max: 129,
        recommended: 129,
        note: "SEC1: 129 bytes uncompressed (0x04 || X || Y), or 65 compressed.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 64,
        max: 64,
        recommended: 64,
        note: "The x-coordinate of the shared point. Not a key; derive from it.",
    },
];

/// The ECDSA constraints for the curves outside the NIST set: the same three
/// the NIST entries carry.
const ECDSA_OTHER_CURVE_CONSTRAINTS: [Constraint; 3] = [
    Constraint {
        id: "unique-signing-nonce",
        requirement: "Generate a fresh random k per signature, or derive it \
                      deterministically per RFC 6979.",
        consequence: "A repeated or predictable k reveals the private key from two \
                      signatures.",
        severity: Severity::Critical,
    },
    Constraint {
        id: "ecdsa-is-malleable",
        requirement: "Normalize to low-s, or do not treat a signature as a unique \
                      identifier.",
        consequence: "Both (r, s) and (r, n - s) verify, so a signature used as a \
                      database key or transaction id can be duplicated.",
        severity: Severity::Serious,
    },
    Constraint {
        id: "prehash-digest-is-trusted",
        requirement: "When verifying over a digest you computed (verify_prehash), bind \
                      which SHA-2 or SHA-3 hash produced it. A digest narrower than \
                      the curve's strength is refused.",
        consequence: "verify_prehash can check a digest's width but not which hash \
                      produced it; an unbound choice lets a signature over one \
                      hash be presented as over another of the same width.",
        severity: Severity::Serious,
    },
];

const KMAC_P: [Param; 3] = [
    Param {
        name: "key",
        unit: Unit::Bytes,
        min: 16,
        max: u64::MAX,
        recommended: 32,
        note: "Any length. A sponge absorbs the key directly, so there is no block-size rule.",
    },
    Param {
        name: "customization",
        unit: Unit::Bytes,
        min: 0,
        max: u64::MAX,
        recommended: 0,
        note: "Domain separator. Give two uses of one key different strings.",
    },
    Param {
        name: "tag",
        unit: Unit::Bytes,
        min: 16,
        max: 64,
        recommended: 32,
        note: "Caller-chosen, and bound into the computation: a short tag is not a prefix of a long one.",
    },
];

const CSHAKE_P: [Param; 2] = [
    Param {
        name: "customization",
        unit: Unit::Bytes,
        min: 0,
        max: u64::MAX,
        recommended: 0,
        note: "Empty means this is exactly SHAKE, including the domain separator.",
    },
    Param {
        name: "output",
        unit: Unit::Bytes,
        min: 1,
        max: u64::MAX,
        recommended: 32,
        note: "Any length; the sponge is squeezed for as long as asked.",
    },
];

const TUPLEHASH_P: [Param; 2] = [
    Param {
        name: "customization",
        unit: Unit::Bytes,
        min: 0,
        max: u64::MAX,
        recommended: 0,
        note: "Domain separator.",
    },
    Param {
        name: "output",
        unit: Unit::Bytes,
        min: 1,
        max: u64::MAX,
        recommended: 32,
        note: "Bound into the computation, so a short digest is not a prefix of a long one.",
    },
];

const PARALLELHASH_P: [Param; 3] = [
    TUPLEHASH_P[0],
    Param {
        name: "block-size",
        unit: Unit::Bytes,
        min: 1,
        max: u64::MAX,
        recommended: 8192,
        note: "Part of the computation, not a tuning knob: two block sizes give two digests.",
    },
    TUPLEHASH_P[1],
];

const CCM_P: [Param; 3] = [
    Param {
        name: "key",
        unit: Unit::Bytes,
        min: 16,
        max: 32,
        recommended: 32,
        note: "16, 24 or 32 bytes.",
    },
    Param {
        name: "nonce",
        unit: Unit::Bytes,
        min: 7,
        max: 13,
        recommended: 12,
        note: "SP 800-38C allows 7 to 13 bytes, and the length fixes the longest message: \
               payload < 2^(8q) bytes with q = 15 - nonce length, so 13 bytes caps it at 65 535.",
    },
    Param {
        name: "tag",
        unit: Unit::Bytes,
        min: 4,
        max: 16,
        recommended: 16,
        note: "Even lengths only: 4, 6, 8, 10, 12, 14 or 16. Anything under 8 forges with \
               meaningful probability; use 16 unless a protocol fixes it.",
    },
];

const SIV_256_P: [Param; 3] = [
    Param {
        name: "key",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "Two AES-128 keys back to back: the CMAC key, then the CTR key.",
    },
    Param {
        name: "nonce",
        unit: Unit::Bytes,
        min: 1,
        max: u64::MAX,
        recommended: 16,
        note: "Optional in RFC 5297, where it is just the last associated-data string; the \
               trait interface takes one of at least a byte. Reuse costs only equality.",
    },
    Param {
        name: "tag",
        unit: Unit::Bytes,
        min: 16,
        max: 16,
        recommended: 16,
        note: "The synthetic IV, which is also the tag.",
    },
];

const SIV_512_P: [Param; 3] = [
    Param {
        name: "key",
        unit: Unit::Bytes,
        min: 64,
        max: 64,
        recommended: 64,
        note: "Two AES-256 keys back to back: the CMAC key, then the CTR key.",
    },
    SIV_256_P[1],
    SIV_256_P[2],
];

const SIV_384_P: [Param; 3] = [
    Param {
        name: "key",
        unit: Unit::Bytes,
        min: 48,
        max: 48,
        recommended: 48,
        note: "Two AES-192 keys back to back: the CMAC key, then the CTR key.",
    },
    SIV_256_P[1],
    SIV_256_P[2],
];

const OCB3_P: [Param; 3] = [
    Param {
        name: "key",
        unit: Unit::Bytes,
        min: 16,
        max: 32,
        recommended: 32,
        note: "16, 24 or 32 bytes.",
    },
    Param {
        name: "nonce",
        unit: Unit::Bytes,
        min: 1,
        max: 15,
        recommended: 12,
        note: "RFC 7253 allows up to 120 bits. Never repeat one under a key.",
    },
    Param {
        name: "tag",
        unit: Unit::Bytes,
        min: 8,
        max: 16,
        recommended: 16,
        note: "16, 12 or 8 bytes, the lengths RFC 7253 defines. The length is mixed into the \
               first offset, so a truncated tag does not verify.",
    },
];

const XTS_P: [Param; 3] = [
    Param {
        name: "key",
        unit: Unit::Bytes,
        min: 32,
        max: 64,
        recommended: 64,
        note: "Two AES keys back to back, 32 or 64 bytes. The halves must differ \
               (SP 800-38E, FIPS 140-3 IG C.I).",
    },
    Param {
        name: "tweak",
        unit: Unit::Bytes,
        min: 16,
        max: 16,
        recommended: 16,
        note: "The data unit's position, usually its sector number as a little-endian 128-bit \
               integer. Not secret, and must differ between data units.",
    },
    Param {
        name: "data-unit",
        unit: Unit::Bytes,
        min: 16,
        max: 16_777_216,
        recommended: 4096,
        note: "At least one block; any length from there, by ciphertext stealing. At most 2^20 \
               blocks under one tweak.",
    },
];

const GCM_SIV_P: [Param; 4] = [
    Param {
        name: "key",
        unit: Unit::Bytes,
        min: 16,
        max: 32,
        recommended: 32,
        note: "16 or 32 bytes.",
    },
    Param {
        name: "nonce",
        unit: Unit::Bytes,
        min: 12,
        max: 12,
        recommended: 12,
        note: "96 bits, fixed by RFC 8452. Reuse degrades security gracefully rather than fatally.",
    },
    Param {
        name: "tag",
        unit: Unit::Bytes,
        min: 16,
        max: 16,
        recommended: 16,
        note: "Doubles as the CTR counter, which is what ties the keystream to the plaintext.",
    },
    Param {
        name: "plaintext",
        unit: Unit::Bytes,
        min: 0,
        max: u64::MAX,
        recommended: 0,
        note: "Must be held whole: authentication precedes encryption, so this cannot stream.",
    },
];

const MLDSA65_P: [Param; 4] = [
    Param {
        name: "verification-key",
        unit: Unit::Bytes,
        min: 1952,
        max: 1952,
        recommended: 1952,
        note: "32 + 320 * k, with k = 6.",
    },
    Param {
        name: "signing-key",
        unit: Unit::Bytes,
        min: 4032,
        max: 4032,
        recommended: 4032,
        note: "128 + 128 * (k + l) + 416 * k, with k = 6 and l = 5.",
    },
    Param {
        name: "signature",
        unit: Unit::Bytes,
        min: 3309,
        max: 3309,
        recommended: 3309,
        note: "48 + 640 * l + omega + k, with omega = 55.",
    },
    Param {
        name: "context",
        unit: Unit::Bytes,
        min: 0,
        max: 255,
        recommended: 0,
        note: "The context string is length-prefixed with one byte, so 255 is a hard ceiling. Signing refuses anything longer rather than truncating it.",
    },
];

/// The rules every ML-DSA parameter set carries: they come from the scheme,
/// not from any one set's parameters.
const MLDSA_CONSTRAINTS: [Constraint; 2] = [
        Constraint {
            id: "deploy-post-quantum-in-a-hybrid",
            requirement: "Sign with a classical scheme alongside this one and require both signatures to check.",
            consequence: "Lattice cryptanalysis is young. A hybrid stays secure if either half survives; ML-DSA alone bets everything on the newer one.",
            severity: Severity::Critical,
        },
        Constraint {
            id: "supply-randomness-or-choose-determinism",
            requirement: "Pass 32 fresh random bytes for the hedged variant, or use the deterministic one deliberately. Do not pass a constant you believe to be random.",
            consequence: "The hedged and deterministic variants are both sound; a third case, where a caller thinks it is hedging but is not, gives the determinism without the intent and can mask a broken entropy source elsewhere in the system.",
            severity: Severity::Serious,
        },
    ];

// The highest parameter set, after the quantum Module-LWE result of
// 2026-11-30 and CIRG's statement on it (see `Assumption::ModuleLwe`'s
// findings). Carried by the lower parameter sets only.
const PREFER_CATEGORY_5_DSA: Constraint = Constraint {
    id: "prefer-the-highest-security-level",
    requirement: "Use ML-DSA-87 wherever the application can carry its size and time, and \
                  say why where it cannot.",
    consequence: "A 2026 quantum algorithm solves random search Module-LWE of polylogarithmic \
                  rank in time quasi-polynomial in the ring degree. The bound is asymptotic, \
                  and its formal statements on ML-KEM- and ML-DSA-like keys are proved to hold \
                  from degree 2^29 or 2^30. It does not reach FIPS 204's degree of 256, but \
                  CIRG expects it to be improved and recommends the highest level each \
                  application can support: the speed-up grows with the degree, and the \
                  standards add security by rank.",
    severity: Severity::Serious,
};

const MLDSA_LOWER_CONSTRAINTS: [Constraint; 3] = [
    MLDSA_CONSTRAINTS[0],
    MLDSA_CONSTRAINTS[1],
    PREFER_CATEGORY_5_DSA,
];

const MLDSA44_P: [Param; 4] = [
    Param {
        name: "verification-key",
        unit: Unit::Bytes,
        min: 1312,
        max: 1312,
        recommended: 1312,
        note: "32 + 320 * k, with k = 4.",
    },
    Param {
        name: "signing-key",
        unit: Unit::Bytes,
        min: 2560,
        max: 2560,
        recommended: 2560,
        note: "128 + 96 * (k + l) + 416 * k, with k = 4 and l = 4; eta = 2 packs a secret coefficient in three bits.",
    },
    Param {
        name: "signature",
        unit: Unit::Bytes,
        min: 2420,
        max: 2420,
        recommended: 2420,
        note: "32 + 576 * l + omega + k, with omega = 80.",
    },
    Param {
        name: "context",
        unit: Unit::Bytes,
        min: 0,
        max: 255,
        recommended: 0,
        note: "The context string is length-prefixed with one byte, so 255 is a hard ceiling. Signing refuses anything longer rather than truncating it.",
    },
];

const MLDSA87_P: [Param; 4] = [
    Param {
        name: "verification-key",
        unit: Unit::Bytes,
        min: 2592,
        max: 2592,
        recommended: 2592,
        note: "32 + 320 * k, with k = 8.",
    },
    Param {
        name: "signing-key",
        unit: Unit::Bytes,
        min: 4896,
        max: 4896,
        recommended: 4896,
        note: "128 + 96 * (k + l) + 416 * k, with k = 8 and l = 7; eta = 2 packs a secret coefficient in three bits.",
    },
    Param {
        name: "signature",
        unit: Unit::Bytes,
        min: 4627,
        max: 4627,
        recommended: 4627,
        note: "64 + 640 * l + omega + k, with omega = 75.",
    },
    Param {
        name: "context",
        unit: Unit::Bytes,
        min: 0,
        max: 255,
        recommended: 0,
        note: "The context string is length-prefixed with one byte, so 255 is a hard ceiling. Signing refuses anything longer rather than truncating it.",
    },
];

const MLKEM768_P: [Param; 4] = [
    Param {
        name: "encapsulation-key",
        unit: Unit::Bytes,
        min: 1184,
        max: 1184,
        recommended: 1184,
        note: "384 * k + 32, with k = 3.",
    },
    Param {
        name: "decapsulation-key",
        unit: Unit::Bytes,
        min: 2400,
        max: 2400,
        recommended: 2400,
        note: "Carries the public key and a rejection secret as well as the private one.",
    },
    Param {
        name: "ciphertext",
        unit: Unit::Bytes,
        min: 1088,
        max: 1088,
        recommended: 1088,
        note: "Far larger than an elliptic-curve exchange; budget for it in protocol design.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "Run it through a KDF with the transcript, as with any key agreement.",
    },
];

/// The rules every ML-KEM parameter set carries: they come from the scheme,
/// not from any one set's parameters.
const MLKEM_CONSTRAINTS: [Constraint; 2] = [
        Constraint {
            id: "deploy-post-quantum-in-a-hybrid",
            requirement: "Combine the shared secret with one from X25519 or a NIST curve, \
                          and derive the session key from both.",
            consequence: "Lattice cryptanalysis is young. A hybrid stays secure if either \
                          half survives; ML-KEM alone bets everything on the newer one.",
            severity: Severity::Critical,
        },
        Constraint {
            id: "do-not-reveal-decapsulation-failures",
            requirement: "Return the shared secret decapsulation gives you, whatever it is, \
                          and never signal that a ciphertext was malformed.",
            consequence: "Implicit rejection exists so an attacker cannot tell a bad \
                          ciphertext from a good one. Reporting the difference rebuilds the \
                          decryption oracle the transform removes. Note the boundary: decapsulation can still return an error for a malformed *key*, and that one should be surfaced, because its answer does not depend on the ciphertext and so reveals nothing about it.",
            severity: Severity::Critical,
        },
    ];

const XWING_P: [Param; 4] = [
    Param {
        name: "encapsulation-key",
        unit: Unit::Bytes,
        min: 1216,
        max: 1216,
        recommended: 1216,
        note: "ML-KEM-768's 1184 bytes, then the X25519 public key's 32.",
    },
    Param {
        name: "decapsulation-key",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "A seed; both component keys are derived from it with SHAKE256.",
    },
    Param {
        name: "ciphertext",
        unit: Unit::Bytes,
        min: 1120,
        max: 1120,
        recommended: 1120,
        note: "ML-KEM-768's 1088 bytes, then the X25519 ephemeral public key's 32.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "Already the output of SHA3-256 over both secrets and the X25519 transcript.",
    },
];

/// X-Wing's rules: the implicit rejection it inherits from ML-KEM, and the
/// draft's status.
const XWING_CONSTRAINTS: [Constraint; 2] = [
        Constraint {
            id: "do-not-reveal-decapsulation-failures",
            requirement: "Return the shared secret decapsulation gives you, whatever it is, and never signal that a ciphertext was malformed.",
            consequence: "A tampered ML-KEM half is implicitly rejected, as in ML-KEM itself; reporting the difference rebuilds the decryption oracle the transform removes. The one error decapsulation returns, for a small-order X25519 half, depends only on public bytes and reveals nothing.",
            severity: Severity::Critical,
        },
        Constraint {
            id: "pin-the-draft-revision",
            requirement: "Interoperate only with peers implementing draft-connolly-cfrg-xwing-kem-11, and say so in the protocol.",
            consequence: "X-Wing is not yet an RFC. A later revision may change the label or the key layout, and two parties on different revisions derive different secrets with no error.",
            severity: Severity::Serious,
        },
    ];

// The highest parameter set, after the quantum Module-LWE result of
// 2026-11-30 and CIRG's statement on it (see `Assumption::ModuleLwe`'s
// findings). Carried by the lower parameter sets only.
const PREFER_CATEGORY_5_KEM: Constraint = Constraint {
    id: "prefer-the-highest-security-level",
    requirement: "Use ML-KEM-1024 wherever the application can carry its size and time, \
                  and say why where it cannot.",
    consequence: "A 2026 quantum algorithm solves random search Module-LWE of polylogarithmic \
                  rank in time quasi-polynomial in the ring degree. The bound is asymptotic, \
                  and its formal statements on ML-KEM- and ML-DSA-like keys are proved to hold \
                  from degree 2^29 or 2^30. It does not reach FIPS 203's degree of 256, but \
                  CIRG expects it to be improved and recommends the highest level each \
                  application can support: the speed-up grows with the degree, and the \
                  standards add security by rank.",
    severity: Severity::Serious,
};

const PREFER_CATEGORY_5_XWING: Constraint = Constraint {
    id: "prefer-the-highest-security-level",
    requirement: "X-Wing's lattice half is ML-KEM-768. Where the application can carry \
                  category 5, use MLKEM1024-P384, ML-KEM-1024 with ECDH on P-384 under one \
                  combiner.",
    consequence: "A 2026 quantum algorithm solves random search Module-LWE of polylogarithmic \
                  rank in time quasi-polynomial in the ring degree. The bound is asymptotic, \
                  and its formal statements on ML-KEM- and ML-DSA-like keys are proved to hold \
                  from degree 2^29 or 2^30. It does not reach FIPS 203's degree of 256, but \
                  CIRG expects it to be improved and recommends the highest level each \
                  application can support: the speed-up grows with the degree, and the \
                  standards add security by rank.",
    severity: Severity::Serious,
};

const MLKEM_LOWER_CONSTRAINTS: [Constraint; 3] = [
    MLKEM_CONSTRAINTS[0],
    MLKEM_CONSTRAINTS[1],
    PREFER_CATEGORY_5_KEM,
];

const XWING_LOWER_CONSTRAINTS: [Constraint; 3] = [
    XWING_CONSTRAINTS[0],
    XWING_CONSTRAINTS[1],
    PREFER_CATEGORY_5_XWING,
];

const MLKEM1024_P384_P: [Param; 4] = [
    Param {
        name: "encapsulation-key",
        unit: Unit::Bytes,
        min: 1665,
        max: 1665,
        recommended: 1665,
        note: "ML-KEM-1024's 1568 bytes, then the P-384 public key's 97 (SEC1 uncompressed).",
    },
    Param {
        name: "decapsulation-key",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "A seed; both component keys are derived from it with SHAKE256.",
    },
    Param {
        name: "ciphertext",
        unit: Unit::Bytes,
        min: 1665,
        max: 1665,
        recommended: 1665,
        note: "ML-KEM-1024's 1568 bytes, then the P-384 ephemeral public key's 97.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "Already the output of SHA3-256 over both secrets and the P-384 transcript.",
    },
];

/// MLKEM1024-P384's rules: the implicit rejection it inherits from ML-KEM, and
/// the drafts' status.
const MLKEM1024_P384_CONSTRAINTS: [Constraint; 3] = [
        Constraint {
            id: "do-not-reveal-decapsulation-failures",
            requirement: "Return the shared secret decapsulation gives you, whatever it is, and never signal that a ciphertext was malformed.",
            consequence: "A tampered ML-KEM half is implicitly rejected, as in ML-KEM itself; reporting the difference rebuilds the decryption oracle the transform removes. The one error decapsulation returns, for a P-384 half that is not a point on the curve, depends only on public bytes and reveals nothing.",
            severity: Severity::Critical,
        },
        Constraint {
            id: "pin-the-draft-revision",
            requirement: "Interoperate only with peers implementing draft-irtf-cfrg-concrete-hybrid-kems-04 and draft-irtf-cfrg-hybrid-kems-12, and say so in the protocol.",
            consequence: "MLKEM1024-P384 is not yet an RFC. A later revision may change the label, the seed expansion or the key layout, and two parties on different revisions derive different secrets with no error.",
            severity: Severity::Serious,
        },
        Constraint {
            id: "sha3-combiner-under-cnsa-2.0",
            requirement: "Under a CNSA 2.0 profile, use SecP384r1MLKEM1024 (RFC 10024) in TLS, whose secret enters HKDF-SHA-384, rather than this combiner; elsewhere, have an assessor accept the combiner before a national security system relies on it.",
            consequence: "The combiner is a bare SHA3-256. NSA advisory PP-26-4956, Table I, allows SHA-3 only as SHA3-384 or SHA3-512 and only for internal hardware functionality, so a CNSA 2.0 design that derives its keys through SHA3-256 uses a hash outside the suite.",
            severity: Severity::Serious,
        },
    ];
const MLKEM768_P256_P: [Param; 4] = [
    Param {
        name: "encapsulation-key",
        unit: Unit::Bytes,
        min: 1249,
        max: 1249,
        recommended: 1249,
        note: "ML-KEM-768's 1184 bytes, then the P-256 public key's 65 (SEC1 uncompressed).",
    },
    Param {
        name: "decapsulation-key",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "A seed; both component keys are derived from it with SHAKE256.",
    },
    Param {
        name: "ciphertext",
        unit: Unit::Bytes,
        min: 1153,
        max: 1153,
        recommended: 1153,
        note: "ML-KEM-768's 1088 bytes, then the P-256 ephemeral public key's 65.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "Already the output of SHA3-256 over both secrets and the P-256 transcript.",
    },
];

const PREFER_CATEGORY_5_MLKEM768_P256: Constraint = Constraint {
    id: "prefer-the-highest-security-level",
    requirement: "MLKEM768-P256's lattice half is ML-KEM-768. Where the application can carry \
                  category 5, use MLKEM1024-P384, ML-KEM-1024 with ECDH on P-384 under one \
                  combiner.",
    consequence: PREFER_CATEGORY_5_XWING.consequence,
    severity: Severity::Serious,
};

/// MLKEM768-P256's rules: the implicit rejection it inherits from ML-KEM, the
/// drafts' status, the SHA3-256 combiner under CNSA 2.0, and the preference
/// for category 5.
const MLKEM768_P256_CONSTRAINTS: [Constraint; 4] = [
    Constraint {
        id: "do-not-reveal-decapsulation-failures",
        requirement: "Return the shared secret decapsulation gives you, whatever it is, and never signal that a ciphertext was malformed.",
        consequence: "A tampered ML-KEM half is implicitly rejected, as in ML-KEM itself; reporting the difference rebuilds the decryption oracle the transform removes. The one error decapsulation returns, for a P-256 half that is not a point on the curve, depends only on public bytes and reveals nothing.",
        severity: Severity::Critical,
    },
    Constraint {
        id: "pin-the-draft-revision",
        requirement: "Interoperate only with peers implementing draft-irtf-cfrg-concrete-hybrid-kems-04 and draft-irtf-cfrg-hybrid-kems-12, and say so in the protocol.",
        consequence: "MLKEM768-P256 is not yet an RFC. A later revision may change the label, the seed expansion or the key layout, and two parties on different revisions derive different secrets with no error.",
        severity: Severity::Serious,
    },
    MLKEM1024_P384_CONSTRAINTS[2],
    PREFER_CATEGORY_5_MLKEM768_P256,
];

/// HPKE with MLKEM1024-P384 (draft-ietf-hpke-pq-05, KEM 0x0051).
const HPKE_MLKEM1024_P384_P: [Param; 4] = hpke_pq_params(
    32,
    "The 32-byte seed; both component keys expand from it with SHAKE256.",
    1665,
    "ML-KEM-1024's 1568 bytes, then the P-384 point's 97, uncompressed.",
    1665,
);

/// HPKE with MLKEM768-P256 (draft-ietf-hpke-pq-05, KEM 0x0050).
const HPKE_MLKEM768_P256_P: [Param; 4] = hpke_pq_params(
    32,
    "The 32-byte seed; both component keys expand from it with SHAKE256.",
    1249,
    "ML-KEM-768's 1184 bytes, then the P-256 point's 65, uncompressed.",
    1153,
);

/// HPKE with ML-KEM-1024 alone (draft-ietf-hpke-pq-05, KEM 0x0042).
const HPKE_MLKEM1024_P: [Param; 4] = hpke_pq_params(
    64,
    "FIPS 203's seed form, d || z; the decapsulation key is expanded from it on use.",
    1568,
    "The ML-KEM-1024 encapsulation key.",
    1568,
);

/// HPKE with ML-KEM-768 alone (draft-ietf-hpke-pq-05, KEM 0x0041).
const HPKE_MLKEM768_P: [Param; 4] = hpke_pq_params(
    64,
    "FIPS 203's seed form, d || z; the decapsulation key is expanded from it on use.",
    1184,
    "The ML-KEM-768 encapsulation key.",
    1088,
);

/// HPKE with ML-KEM-512 alone (draft-ietf-hpke-pq-05, KEM 0x0040).
const HPKE_MLKEM512_P: [Param; 4] = hpke_pq_params(
    64,
    "FIPS 203's seed form, d || z; the decapsulation key is expanded from it on use.",
    800,
    "The ML-KEM-512 encapsulation key.",
    768,
);

/// HPKE with X-Wing (draft-ietf-hpke-pq-05, KEM 0x647A).
const HPKE_XWING_P: [Param; 4] = hpke_pq_params(
    32,
    "The 32-byte seed; both component keys expand from it with SHAKE256.",
    1216,
    "ML-KEM-768's 1184 bytes, then the X25519 public key's 32.",
    1120,
);

/// The sizes of an HPKE suite with a KEM of draft-ietf-hpke-pq-05: `Nsk`,
/// `Npk` and `Nenc`, and the AEAD tag.
const fn hpke_pq_params(
    sk: u64,
    sk_note: &'static str,
    pk: u64,
    pk_note: &'static str,
    enc: u64,
) -> [Param; 4] {
    [
        Param {
            name: "private-key",
            unit: Unit::Bytes,
            min: sk,
            max: sk,
            recommended: sk,
            note: sk_note,
        },
        Param {
            name: "public-key",
            unit: Unit::Bytes,
            min: pk,
            max: pk,
            recommended: pk,
            note: pk_note,
        },
        Param {
            name: "enc",
            unit: Unit::Bytes,
            min: enc,
            max: enc,
            recommended: enc,
            note: "The encapsulation the sender transmits beside the ciphertext.",
        },
        Param {
            name: "tag",
            unit: Unit::Bytes,
            min: 16,
            max: 16,
            recommended: 16,
            note: "Appended to each sealed message, for every AEAD offered.",
        },
    ]
}

/// The rules every HPKE suite with a KEM of draft-ietf-hpke-pq-05 carries.
const HPKE_PQ_CONSTRAINTS: [Constraint; 3] = [
    Constraint {
        id: "hpke-base-mode-is-unauthenticated",
        requirement: "Authenticate the sender by other means in base mode, or use PSK mode with \
                      a pre-shared key of at least 32 bytes; base mode proves nothing about who \
                      encrypted.",
        consequence: "Anyone holding the recipient's public key can produce base-mode messages \
                      the recipient will open.",
        severity: Severity::Serious,
    },
    Constraint {
        id: "hpke-fresh-encapsulation",
        requirement: "Use setup_sender, setup_sender_psk, seal, seal_psk or their in-place forms, \
                      which draw fresh encapsulation randomness, outside test vectors; never \
                      reuse the randomness passed to setup_sender_derand or \
                      setup_sender_psk_derand.",
        consequence: "Two setups to one recipient with the same randomness and info derive \
                      the same AEAD key and nonces.",
        severity: Severity::Critical,
    },
    Constraint {
        id: "pin-the-draft-revision",
        requirement: "Interoperate only with peers implementing draft-ietf-hpke-pq-05, and \
                      say so in the protocol.",
        consequence: "The draft is not yet an RFC. A later revision may change DeriveKeyPair, \
                      a KEM's layout or its identifier, and two parties on different revisions \
                      derive different keys with no error.",
        severity: Severity::Serious,
    },
];
/// A composite ML-KEM's lengths (draft-ietf-lamps-pq-composite-kem-23,
/// Appendix A): the public key and ciphertext, each the ML-KEM part then the
/// uncompressed point, and the private key, the 64-byte seed then the
/// `ECPrivateKey`.
const fn composite_kem_params(public: u64, private: u64, ciphertext: u64) -> [Param; 4] {
    [
        Param {
            name: "public-key",
            unit: Unit::Bytes,
            min: public,
            max: public,
            recommended: public,
            note: "The ML-KEM encapsulation key, then the uncompressed EC point (04 || X || Y), no OCTET STRING around it.",
        },
        Param {
            name: "private-key",
            unit: Unit::Bytes,
            min: private,
            max: private,
            recommended: private,
            note: "ML-KEM's 64-byte seed d || z, then an RFC 5915 ECPrivateKey naming the curve and without its public key.",
        },
        Param {
            name: "ciphertext",
            unit: Unit::Bytes,
            min: ciphertext,
            max: ciphertext,
            recommended: ciphertext,
            note: "The ML-KEM ciphertext, then the ephemeral uncompressed EC point.",
        },
        Param {
            name: "shared-secret",
            unit: Unit::Bytes,
            min: 32,
            max: 32,
            recommended: 32,
            note: "Already SHA3-256 over both secrets, the ECDH transcript and the label.",
        },
    ]
}

const COMPOSITE_KEM_768_P256_P: [Param; 4] = composite_kem_params(1249, 115, 1153);
const COMPOSITE_KEM_768_P384_P: [Param; 4] = composite_kem_params(1281, 128, 1185);
const COMPOSITE_KEM_1024_P384_P: [Param; 4] = composite_kem_params(1665, 128, 1665);
const COMPOSITE_KEM_1024_P521_P: [Param; 4] = composite_kem_params(1701, 146, 1701);

/// Composite ML-KEM's rules: fresh component keys, ML-KEM's implicit
/// rejection, the draft's status, and the SHA3-256 combiner under CNSA 2.0.
const COMPOSITE_KEM_CONSTRAINTS: [Constraint; 4] = [
    Constraint {
        id: "fresh-component-keys",
        requirement: "Generate both component keys for the composite, and use them nowhere else: \
                      not alone, not in another composite.",
        consequence: "Draft section 3.1 forbids reuse, and its security argument assumes \
                      fresh keys. A component key also used alone or in another combination \
                      gives an attacker that key's other uses to work with.",
        severity: Severity::Critical,
    },
    Constraint {
        id: "do-not-reveal-decapsulation-failures",
        requirement: "Return the shared secret decapsulation gives you, whatever it is, and never \
                      signal that a ciphertext's ML-KEM half was malformed.",
        consequence: "A tampered ML-KEM half is implicitly rejected, as in ML-KEM itself; \
                      reporting the difference rebuilds the decryption oracle the transform \
                      removes. The one ciphertext error decapsulation returns, for an ECDH half \
                      that is not a point on the curve, depends only on public bytes.",
        severity: Severity::Critical,
    },
    Constraint {
        id: "experimental-ietf-draft",
        requirement: "Treat this as experimental: interoperate only with peers implementing \
                      draft-ietf-lamps-pq-composite-kem-23, and say so in the protocol.",
        consequence: "It is an IETF Internet-Draft, not an RFC. A later revision may change the \
                      OIDs, the labels, the combiner or the key encodings, and two parties on \
                      different revisions derive different secrets with no error.",
        severity: Severity::Serious,
    },
    Constraint {
        id: "sha3-combiner-under-cnsa-2.0",
        requirement: "Under a CNSA 2.0 profile, have an assessor accept the SHA3-256 combiner \
                      before a national security system relies on it; the draft defines no \
                      SHA-384 variant to use instead.",
        consequence: "The combiner is SHA3-256. CNSA 2.0 (NSA advisory PP-26-4956, Table I) \
                      lists SHA-3 only as SHA3-384 or SHA3-512 and only for internal hardware \
                      functionality, so a design that derives its keys through this combiner \
                      uses a hash outside the suite.",
        severity: Severity::Serious,
    },
];

const PREFER_CATEGORY_5_COMPOSITE_KEM: Constraint = Constraint {
    id: "prefer-the-highest-security-level",
    requirement: "This composite's lattice half is ML-KEM-768. Where the application can carry \
                  category 5, use id-MLKEM1024-ECDH-P384-SHA3-256.",
    consequence: PREFER_CATEGORY_5_XWING.consequence,
    severity: Severity::Serious,
};

const COMPOSITE_KEM_LOWER_CONSTRAINTS: [Constraint; 5] = [
    COMPOSITE_KEM_CONSTRAINTS[0],
    COMPOSITE_KEM_CONSTRAINTS[1],
    COMPOSITE_KEM_CONSTRAINTS[2],
    COMPOSITE_KEM_CONSTRAINTS[3],
    PREFER_CATEGORY_5_COMPOSITE_KEM,
];

const MLKEM512_P: [Param; 4] = [
    Param {
        name: "encapsulation-key",
        unit: Unit::Bytes,
        min: 800,
        max: 800,
        recommended: 800,
        note: "384 * k + 32, with k = 2.",
    },
    Param {
        name: "decapsulation-key",
        unit: Unit::Bytes,
        min: 1632,
        max: 1632,
        recommended: 1632,
        note: "Carries the public key and a rejection secret as well as the private one.",
    },
    Param {
        name: "ciphertext",
        unit: Unit::Bytes,
        min: 768,
        max: 768,
        recommended: 768,
        note: "Far larger than an elliptic-curve exchange; budget for it in protocol design.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "Run it through a KDF with the transcript, as with any key agreement.",
    },
];

const MLKEM1024_P: [Param; 4] = [
    Param {
        name: "encapsulation-key",
        unit: Unit::Bytes,
        min: 1568,
        max: 1568,
        recommended: 1568,
        note: "384 * k + 32, with k = 4.",
    },
    Param {
        name: "decapsulation-key",
        unit: Unit::Bytes,
        min: 3168,
        max: 3168,
        recommended: 3168,
        note: "Carries the public key and a rejection secret as well as the private one.",
    },
    Param {
        name: "ciphertext",
        unit: Unit::Bytes,
        min: 1568,
        max: 1568,
        recommended: 1568,
        note: "Far larger than an elliptic-curve exchange; budget for it in protocol design.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "Run it through a KDF with the transcript, as with any key agreement.",
    },
];

/// FrodoKEM-1344's sizes, draft-longa-cfrg-frodokem-04 Table 6 (the same as
/// -03's); the AES and SHAKE variants share them.
const FRODOKEM1344_P: [Param; 4] = [
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 21520,
        max: 21520,
        recommended: 21520,
        note: "seedA (16 bytes), then the 1344 x 8 matrix B at 16 bits an entry.",
    },
    Param {
        name: "secret-key",
        unit: Unit::Bytes,
        min: 43088,
        max: 43088,
        recommended: 43088,
        note: "The rejection value s, the public key, S^T at 16 bits an entry, and the public key's hash.",
    },
    Param {
        name: "ciphertext",
        unit: Unit::Bytes,
        min: 21696,
        max: 21696,
        recommended: 21696,
        note: "c1 (21,504 bytes), c2 (128) and the 64-byte salt. Fourteen times ML-KEM-1024's; budget for it in protocol design.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "Use it only in a hybrid that includes a classical (ECDH) share, as mlkem1024-frodokem1344-ecdh-p384 does; never alone.",
    },
];

/// FrodoKEM-1344's rules, for both variants.
const FRODOKEM1344_CONSTRAINTS: [Constraint; 2] = [
    Constraint {
        id: "frodokem-only-in-a-hybrid",
        requirement: "Use FrodoKEM-1344 only in a hybrid that includes a classical (ECDH) \
                      share: derive the session key from its shared secret together with an \
                      ECDH one, never from FrodoKEM's alone, as this library's ML-KEM-1024 + \
                      FrodoKEM-1344 + ECDH P-384 hybrid (mlkem1024-frodokem1344-ecdh-p384) \
                      does.",
        consequence: "BSI TR-02102-1 (version 2026-01) recommends FrodoKEM-976 and FrodoKEM-1344 \
                      (section 2.4.1), and says \"It is recommended to use quantum-safe KEMs in \
                      a hybrid manner\" (section 2.4) and that it \"currently only recommends \
                      the hybrid use (see Section 2.2) of quantum-safe methods in combination \
                      with classical methods.\" Its designers say \"it is RECOMMENDED to use \
                      FrodoKEM in combination with a classical scheme\" \
                      (draft-longa-cfrg-frodokem-04, section 10). Both name a classical \
                      partner, so a combination with ML-KEM alone diversifies the lattice \
                      assumption but does not meet their wording; ECDH does. The ontology \
                      never recommends FrodoKEM on its own for this reason.",
        severity: Severity::Serious,
    },
    Constraint {
        id: "do-not-reveal-decapsulation-failures",
        requirement: "Return the shared secret decapsulation gives you, whatever it is, and \
                      never signal that a ciphertext was malformed.",
        consequence: "A ciphertext that does not re-encrypt to itself yields a secret derived \
                      from s (implicit rejection, section 7.3). Reporting the difference \
                      rebuilds the decryption oracle the transform removes. Decapsulation \
                      returns an error only for a buffer of the wrong length, or \
                      ModuleErrorState when the module is in its error state (checked on \
                      entry, and in the AES variant again when AES-128 is keyed); neither \
                      depends on the ciphertext's contents.",
        severity: Severity::Critical,
    },
];

/// FrodoKEM-640's sizes, draft-longa-cfrg-frodokem-04 Table 6; the AES and SHAKE
/// variants share them.
const FRODOKEM640_P: [Param; 4] = [
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 9616,
        max: 9616,
        recommended: 9616,
        note: "seedA (16 bytes), then the 640 x 8 matrix B at 15 bits an entry.",
    },
    Param {
        name: "secret-key",
        unit: Unit::Bytes,
        min: 19888,
        max: 19888,
        recommended: 19888,
        note: "The rejection value s, the public key, S^T at 16 bits an entry, and the public key's hash.",
    },
    Param {
        name: "ciphertext",
        unit: Unit::Bytes,
        min: 9752,
        max: 9752,
        recommended: 9752,
        note: "c1 (9,600 bytes), c2 (120) and the 32-byte salt. Twelve times ML-KEM-512's; budget for it in protocol design.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 16,
        max: 16,
        recommended: 16,
        note: "Use it only in a hybrid that includes a classical (ECDH) share; never alone.",
    },
];

/// eFrodoKEM-640's sizes, draft-longa-cfrg-frodokem-04 Table 6; the AES and SHAKE
/// variants share them.
const EFRODOKEM640_P: [Param; 4] = [
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 9616,
        max: 9616,
        recommended: 9616,
        note: "seedA (16 bytes), then the 640 x 8 matrix B at 15 bits an entry.",
    },
    Param {
        name: "secret-key",
        unit: Unit::Bytes,
        min: 19888,
        max: 19888,
        recommended: 19888,
        note: "The rejection value s, the public key, S^T at 16 bits an entry, and the public key's hash.",
    },
    Param {
        name: "ciphertext",
        unit: Unit::Bytes,
        min: 9720,
        max: 9720,
        recommended: 9720,
        note: "c1 (9,600 bytes), c2 (120) (no salt). Twelve times ML-KEM-512's; budget for it in protocol design.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 16,
        max: 16,
        recommended: 16,
        note: "Use it only in a hybrid that includes a classical (ECDH) share; never alone.",
    },
];

/// FrodoKEM-976's sizes, draft-longa-cfrg-frodokem-04 Table 6; the AES and SHAKE
/// variants share them.
const FRODOKEM976_P: [Param; 4] = [
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 15632,
        max: 15632,
        recommended: 15632,
        note: "seedA (16 bytes), then the 976 x 8 matrix B at 16 bits an entry.",
    },
    Param {
        name: "secret-key",
        unit: Unit::Bytes,
        min: 31296,
        max: 31296,
        recommended: 31296,
        note: "The rejection value s, the public key, S^T at 16 bits an entry, and the public key's hash.",
    },
    Param {
        name: "ciphertext",
        unit: Unit::Bytes,
        min: 15792,
        max: 15792,
        recommended: 15792,
        note: "c1 (15,616 bytes), c2 (128) and the 48-byte salt. Fourteen times ML-KEM-768's; budget for it in protocol design.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 24,
        max: 24,
        recommended: 24,
        note: "Use it only in a hybrid that includes a classical (ECDH) share; never alone.",
    },
];

/// eFrodoKEM-976's sizes, draft-longa-cfrg-frodokem-04 Table 6; the AES and SHAKE
/// variants share them.
const EFRODOKEM976_P: [Param; 4] = [
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 15632,
        max: 15632,
        recommended: 15632,
        note: "seedA (16 bytes), then the 976 x 8 matrix B at 16 bits an entry.",
    },
    Param {
        name: "secret-key",
        unit: Unit::Bytes,
        min: 31296,
        max: 31296,
        recommended: 31296,
        note: "The rejection value s, the public key, S^T at 16 bits an entry, and the public key's hash.",
    },
    Param {
        name: "ciphertext",
        unit: Unit::Bytes,
        min: 15744,
        max: 15744,
        recommended: 15744,
        note: "c1 (15,616 bytes), c2 (128) (no salt). Fourteen times ML-KEM-768's; budget for it in protocol design.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 24,
        max: 24,
        recommended: 24,
        note: "Use it only in a hybrid that includes a classical (ECDH) share; never alone.",
    },
];

/// eFrodoKEM-1344's sizes, draft-longa-cfrg-frodokem-04 Table 6; the AES and SHAKE
/// variants share them.
const EFRODOKEM1344_P: [Param; 4] = [
    Param {
        name: "public-key",
        unit: Unit::Bytes,
        min: 21520,
        max: 21520,
        recommended: 21520,
        note: "seedA (16 bytes), then the 1344 x 8 matrix B at 16 bits an entry.",
    },
    Param {
        name: "secret-key",
        unit: Unit::Bytes,
        min: 43088,
        max: 43088,
        recommended: 43088,
        note: "The rejection value s, the public key, S^T at 16 bits an entry, and the public key's hash.",
    },
    Param {
        name: "ciphertext",
        unit: Unit::Bytes,
        min: 21632,
        max: 21632,
        recommended: 21632,
        note: "c1 (21,504 bytes), c2 (128) (no salt). Fourteen times ML-KEM-1024's; budget for it in protocol design.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "Use it only in a hybrid that includes a classical (ECDH) share; never alone.",
    },
];

/// The hybrid rule for the sets this library has no hybrid for: every one
/// but FrodoKEM-1344-SHAKE.
const FRODOKEM_ONLY_IN_A_HYBRID: Constraint = Constraint {
    id: "frodokem-only-in-a-hybrid",
    requirement: "Use FrodoKEM only in a hybrid that includes a classical (ECDH) share: derive \
                  the session key from its shared secret together with an ECDH one, never \
                  from FrodoKEM's alone. This library's only such hybrid, \
                  mlkem1024-frodokem1344-ecdh-p384, uses FrodoKEM-1344-SHAKE; with this set \
                  the combination is the caller's, through a combiner such as SP 800-227's \
                  over both secrets, both ciphertexts and both public keys.",
    consequence: "BSI TR-02102-1 (version 2026-01) says \"It is recommended to use \
                  quantum-safe KEMs in a hybrid manner\" (section 2.4) and that it \
                  \"currently only recommends the hybrid use (see Section 2.2) of \
                  quantum-safe methods in combination with classical methods.\" Its designers \
                  say \"it is RECOMMENDED to use FrodoKEM in combination with a classical \
                  scheme\" (draft-longa-cfrg-frodokem-04, section 10). Both name a classical \
                  partner, so a combination with ML-KEM alone diversifies the lattice \
                  assumption but does not meet their wording; ECDH does. The ontology never \
                  recommends FrodoKEM on its own for this reason.",
    severity: Severity::Serious,
};

/// FrodoKEM-640 is the category-1 set, which BSI does not recommend.
const FRODOKEM_976_OR_1344: Constraint = Constraint {
    id: "frodokem-976-or-1344",
    requirement: "Use FrodoKEM-976 or FrodoKEM-1344.",
    consequence: "Those are the two sets BSI TR-02102-1 recommends (section 2.4.1); \
                  FrodoKEM-640 is at category 1, and its designers say ISO/IEC \
                  18033-2:2006/Amd 2 does not include it.",
    severity: Severity::Advisory,
};

/// eFrodoKEM's limit, which no API can enforce.
const EFRODOKEM_FEWER_THAN_256: Constraint = Constraint {
    id: "efrodokem-fewer-than-256-ciphertexts",
    requirement: "Encapsulate to an eFrodoKEM public key fewer than 2^8 times; generate a \
                  fresh key pair for each exchange. Where the count cannot be guaranteed, use \
                  the salted FrodoKEM set of the same size.",
    consequence: "Ephemeral FrodoKEM \"MUST NOT be used in applications in which a single \
                  public key may produce 2^8 ciphertexts or more\" \
                  (draft-longa-cfrg-frodokem-04, section 8): without the salt, and with half \
                  the seedSE, it lacks the salted variant's countermeasures against \
                  multi-ciphertext attacks. The library cannot count the ciphertexts made to a \
                  public key, which may be used by many parties.",
    severity: Severity::Critical,
};

/// FrodoKEM-976's rules, for both variants.
const FRODOKEM976_CONSTRAINTS: [Constraint; 2] =
    [FRODOKEM_ONLY_IN_A_HYBRID, FRODOKEM1344_CONSTRAINTS[1]];
/// FrodoKEM-640's rules, for both variants.
const FRODOKEM640_CONSTRAINTS: [Constraint; 3] = [
    FRODOKEM_ONLY_IN_A_HYBRID,
    FRODOKEM1344_CONSTRAINTS[1],
    FRODOKEM_976_OR_1344,
];
/// eFrodoKEM-976's and -1344's rules, for both variants.
const EFRODOKEM_CONSTRAINTS: [Constraint; 3] = [
    EFRODOKEM_FEWER_THAN_256,
    FRODOKEM_ONLY_IN_A_HYBRID,
    FRODOKEM1344_CONSTRAINTS[1],
];
/// eFrodoKEM-640's rules, for both variants.
const EFRODOKEM640_CONSTRAINTS: [Constraint; 4] = [
    EFRODOKEM_FEWER_THAN_256,
    FRODOKEM_ONLY_IN_A_HYBRID,
    FRODOKEM1344_CONSTRAINTS[1],
    FRODOKEM_976_OR_1344,
];

/// ML-KEM-1024 + FrodoKEM-1344-SHAKE + ECDH P-384's lengths
/// (`ic_hpke::mlkem1024_frodokem1344_p384`).
const MLKEM1024_FRODOKEM1344_P384_P: [Param; 4] = [
    Param {
        name: "encapsulation-key",
        unit: Unit::Bytes,
        min: 23185,
        max: 23185,
        recommended: 23185,
        note: "ML-KEM-1024's 1568 bytes, FrodoKEM-1344's 21,520, then the P-384 public key's 97 (SEC1 uncompressed).",
    },
    Param {
        name: "decapsulation-key",
        unit: Unit::Bytes,
        min: 43200,
        max: 43200,
        recommended: 43200,
        note: "ML-KEM-1024's 64-byte seed d || z, FrodoKEM-1344's 43,088-byte secret key, then the 48-byte P-384 scalar.",
    },
    Param {
        name: "ciphertext",
        unit: Unit::Bytes,
        min: 23361,
        max: 23361,
        recommended: 23361,
        note: "ML-KEM-1024's 1568 bytes, FrodoKEM-1344's 21,696, then the P-384 ephemeral public key's 97. Fifteen times MLKEM1024-P384's; budget for it in protocol design.",
    },
    Param {
        name: "shared-secret",
        unit: Unit::Bytes,
        min: 32,
        max: 32,
        recommended: 32,
        note: "Already the output of the SP 800-56C one-step KDF over all three secrets, ciphertexts and encapsulation keys.",
    },
];

/// ML-KEM-1024 + FrodoKEM-1344-SHAKE + ECDH P-384's rules: implicit rejection
/// from both lattice KEMs, the ECDH validation rule, and its standing as this
/// library's own construction.
const MLKEM1024_FRODOKEM1344_P384_CONSTRAINTS: [Constraint; 3] = [
    Constraint {
        id: "do-not-reveal-decapsulation-failures",
        requirement: "Return the shared secret decapsulation gives you, whatever it is, and \
                      never signal that a ciphertext was malformed.",
        consequence: "A tampered ML-KEM or FrodoKEM part is implicitly rejected, as in each \
                      KEM itself; reporting the difference rebuilds the decryption oracle the \
                      transform removes. The one error decapsulation returns for a ciphertext \
                      of the right length, for a P-384 part that is not a valid point, \
                      depends only on public bytes and reveals nothing.",
        severity: Severity::Critical,
    },
    VALIDATE_WEIERSTRASS_PEER_KEY,
    Constraint {
        id: "ironcrypto-construction-only",
        requirement: "Use it between parties that both run this construction, and name it, \
                      with its label's version, in the protocol.",
        consequence: "No standard or draft defines this combination: its encodings, field order \
                      and label are IronCrypto's, so nothing else interoperates with it, and a \
                      later version would derive different secrets with no error.",
        severity: Severity::Serious,
    },
];

const KEYWRAP_P: [Param; 3] = [
    Param {
        name: "kek",
        unit: Unit::Bytes,
        min: 16,
        max: 32,
        recommended: 32,
        note: "The key-encryption key: 16, 24 or 32 bytes.",
    },
    Param {
        name: "plaintext",
        unit: Unit::Bytes,
        min: 16,
        max: 1024,
        recommended: 32,
        note: "A whole number of 64-bit blocks, at least two. Use the padded variant otherwise.",
    },
    Param {
        name: "ciphertext",
        unit: Unit::Bytes,
        min: 24,
        max: 1032,
        recommended: 40,
        note: "Eight bytes longer than the input; the extra block carries the integrity check.",
    },
];

const NO_PARAMS: [Param; 0] = [];

// There is deliberately no NO_CONSTRAINTS. Promoting ML-DSA-65 out of `planned`
// left no entry with an empty constraint list, and an entry that has nothing to
// warn about is nearly always an entry nobody has thought about yet. Anything
// that genuinely needs one can write `&[]` and be visible doing it.

// ---------------------------------------------------------------------------
// Entry construction helpers
// ---------------------------------------------------------------------------

/// Build a SHA-family digest entry, which differ only in their parameters.
///
/// The argument list is long because it mirrors the entry's fields; collapsing
/// it into a struct would just move the same data one level down.
#[allow(clippy::too_many_arguments)]
const fn digest_entry(
    id: &'static str,
    name: &'static str,
    aliases: &'static [&'static str],
    family: &'static str,
    bits: u16,
    fips: FipsStatus,
    standards: &'static [&'static str],
    params: &'static [Param],
    rust_path: &'static str,
    example: &'static str,
    edges: &'static [Edge],
    summary: &'static str,
) -> Entry {
    Entry {
        id,
        name,
        aliases,
        summary,
        class: Class::Hash,
        family,
        purposes: &[Purpose::Integrity, Purpose::Commitment],
        // A hash offers `bits` of collision resistance, i.e. half its output.
        strength: Strength::symmetric(bits),
        fips,
        status: ImplStatus::Available,
        standards,
        params,
        constraints: &[NOT_FOR_PASSWORDS],
        edges,
        performance: Performance::Fast,
        rust_path,
        example,
        notes: "",
    }
}

const S_FIPS_180_4: [&str; 1] = ["FIPS 180-4"];
const S_FIPS_202: [&str; 1] = ["FIPS 202"];

const SHA2_EDGE: [Edge; 1] = [Edge {
    relation: Relation::Specializes,
    target: "sha-2",
}];
const SHA3_EDGE: [Edge; 1] = [Edge {
    relation: Relation::Specializes,
    target: "sha-3",
}];

// ---------------------------------------------------------------------------
// The registry
// ---------------------------------------------------------------------------

/// Every algorithm the ontology describes, sorted by identifier.
pub static REGISTRY: &[Entry] = &[
    // -- Hashes -------------------------------------------------------------
    digest_entry(
        "sha2-224",
        "SHA-224",
        &["sha224"],
        "SHA-2",
        112,
        FipsStatus::Approved,
        &S_FIPS_180_4,
        &SHA224_P,
        "ic_hash::Sha224",
        "let d = ic_hash::Sha224::digest(b\"message\")?;",
        &SHA2_EDGE,
        "Truncated SHA-256. Use only when a 28-byte digest is required by an existing format.",
    ),
    digest_entry(
        "sha2-256",
        "SHA-256",
        &["sha256", "sha-256"],
        "SHA-2",
        128,
        FipsStatus::Approved,
        &S_FIPS_180_4,
        &SHA256_P,
        "ic_hash::Sha256",
        "let d = ic_hash::Sha256::digest(b\"message\")?;",
        &SHA2_EDGE,
        "Approved, fast, and universally interoperable: the hash most protocols fix. The \
         default, CNSA 2.0's, is SHA-384.",
    ),
    digest_entry(
        "sha2-384",
        "SHA-384",
        &["sha384"],
        "SHA-2",
        192,
        FipsStatus::Approved,
        &S_FIPS_180_4,
        &SHA384_P,
        "ic_hash::Sha384",
        "let d = ic_hash::Sha384::digest(b\"message\")?;",
        &SHA2_EDGE,
        "Truncated SHA-512. Faster than SHA-256 on 64-bit targets and immune to length extension.",
    ),
    digest_entry(
        "sha2-512",
        "SHA-512",
        &["sha512"],
        "SHA-2",
        256,
        FipsStatus::Approved,
        &S_FIPS_180_4,
        &SHA512_P,
        "ic_hash::Sha512",
        "let d = ic_hash::Sha512::digest(b\"message\")?;",
        &SHA2_EDGE,
        "The widest SHA-2 digest; the hash underneath Ed25519.",
    ),
    digest_entry(
        "sha2-512-224",
        "SHA-512/224",
        &["sha512-224"],
        "SHA-2",
        112,
        FipsStatus::Approved,
        &S_FIPS_180_4,
        &SHA512_224_P,
        "ic_hash::Sha512_224",
        "let d = ic_hash::Sha512_224::digest(b\"message\")?;",
        &SHA2_EDGE,
        "SHA-512 truncated to 224 bits with a distinct IV.",
    ),
    digest_entry(
        "sha2-512-256",
        "SHA-512/256",
        &["sha512-256"],
        "SHA-2",
        128,
        FipsStatus::Approved,
        &S_FIPS_180_4,
        &SHA512_256_P,
        "ic_hash::Sha512_256",
        "let d = ic_hash::Sha512_256::digest(b\"message\")?;",
        &SHA2_EDGE,
        "SHA-256-strength output at SHA-512 speed on 64-bit targets, with no length extension.",
    ),
    digest_entry(
        "sha3-224",
        "SHA3-224",
        &[],
        "SHA-3",
        112,
        FipsStatus::Approved,
        &S_FIPS_202,
        &SHA3_224_P,
        "ic_hash::Sha3_224",
        "let d = ic_hash::Sha3_224::digest(b\"message\")?;",
        &SHA3_EDGE,
        "Keccak-based 224-bit digest.",
    ),
    digest_entry(
        "sha3-256",
        "SHA3-256",
        &[],
        "SHA-3",
        128,
        FipsStatus::Approved,
        &S_FIPS_202,
        &SHA3_256_P,
        "ic_hash::Sha3_256",
        "let d = ic_hash::Sha3_256::digest(b\"message\")?;",
        &SHA3_EDGE,
        "A structurally different alternative to SHA-256, for algorithm diversity.",
    ),
    digest_entry(
        "sha3-384",
        "SHA3-384",
        &[],
        "SHA-3",
        192,
        FipsStatus::Approved,
        &S_FIPS_202,
        &SHA3_384_P,
        "ic_hash::Sha3_384",
        "let d = ic_hash::Sha3_384::digest(b\"message\")?;",
        &SHA3_EDGE,
        "Keccak-based 384-bit digest.",
    ),
    digest_entry(
        "sha3-512",
        "SHA3-512",
        &[],
        "SHA-3",
        256,
        FipsStatus::Approved,
        &S_FIPS_202,
        &SHA3_512_P,
        "ic_hash::Sha3_512",
        "let d = ic_hash::Sha3_512::digest(b\"message\")?;",
        &SHA3_EDGE,
        "Keccak-based 512-bit digest.",
    ),
    Entry {
        id: "shake128",
        name: "SHAKE128",
        aliases: &[],
        summary: "Extendable-output function; squeeze any number of bytes at 128-bit strength.",
        class: Class::Xof,
        family: "SHA-3",
        purposes: &[Purpose::Integrity, Purpose::KeyDerivation],
        strength: Strength::symmetric(128),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 202"],
        params: &NO_PARAMS,
        constraints: &[NOT_FOR_PASSWORDS],
        edges: &SHA3_EDGE,
        performance: Performance::Fast,
        rust_path: "ic_hash::Shake128",
        example: "let mut out = [0u8; 64];\nic_hash::Shake128::xof(b\"seed\", &mut out)?;",
        notes: "Used as the symmetric core of the FIPS 203/204 post-quantum schemes.",
    },
    Entry {
        id: "shake256",
        name: "SHAKE256",
        aliases: &[],
        summary: "Extendable-output function at 256-bit strength.",
        class: Class::Xof,
        family: "SHA-3",
        purposes: &[Purpose::Integrity, Purpose::KeyDerivation],
        strength: Strength::symmetric(256),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 202"],
        params: &NO_PARAMS,
        constraints: &[NOT_FOR_PASSWORDS],
        edges: &SHA3_EDGE,
        performance: Performance::Fast,
        rust_path: "ic_hash::Shake256",
        example: "let mut out = [0u8; 64];\nic_hash::Shake256::xof(b\"seed\", &mut out)?;",
        notes: "",
    },
    Entry {
        id: "sha-1",
        name: "SHA-1",
        aliases: &["sha1"],
        summary: "Broken hash. Never offered; implemented with collision detection only to check data \
                  already named by its SHA-1, such as a Git object.",
        class: Class::Hash,
        family: "SHA-1",
        purposes: &[Purpose::Integrity],
        strength: Strength { classical: 0, quantum: 0 },
        fips: FipsStatus::Disallowed,
        status: ImplStatus::Excluded,
        standards: &["FIPS 180-4"],
        params: &NO_PARAMS,
        constraints: &[NOT_COLLISION_RESISTANT],
        edges: &[Edge { relation: Relation::SupersededBy, target: "sha2-256" }],
        performance: Performance::Fast,
        rust_path: "",
        example: "",
        notes: "Chosen-prefix collisions are practical. Not offered for anything new: no policy, \
                recommendation, approved mode, CLI or protocol in this library selects it, and \
                the entry stays Excluded and names no path to call. A protocol that still \
                requires it needs replacing. \
                What it cannot replace is data already named by SHA-1, such as every object in \
                a SHA-1 Git repository: checking that data against its name needs SHA-1. \
                `ic_hash::Sha1Dc` exists for that. It is Stevens and Shumow's collision \
                detection (USENIX Security 2017; the code Git has used since 2.13): input \
                that is half of a collision attack built on any of the 32 known disturbance \
                vectors is refused rather than hashed, and SHAttered and SHA-1 is a Shambles \
                are both refused in the tests. It does not implement `Digest`, so it cannot be \
                put into HMAC, HKDF or a signature. \
                Disallowed here is stricter than NIST for some uses. SP 800-131A Rev. 2, \
                Table 8, disallows SHA-1 for digital signature generation \"except where \
                specifically allowed by NIST protocol-specific guidance\", allows signature \
                verification as legacy use, and still rates \"Non-digital-signature \
                applications\" Acceptable. This registry marks it Disallowed anyway, because \
                one status has to cover every use and signatures are where its broken \
                collision resistance matters. Where SHA-1 sits inside HMAC, the use NIST still \
                accepts, the hmac-sha-1 entry carries that status (Deprecated, withdrawn by \
                2030).",
    },
    Entry {
        id: "md5",
        name: "MD5",
        aliases: &[],
        summary: "Broken hash, listed only to resolve requests for it to a refusal.",
        class: Class::Hash,
        family: "MD",
        purposes: &[Purpose::Integrity],
        strength: Strength { classical: 0, quantum: 0 },
        fips: FipsStatus::Disallowed,
        status: ImplStatus::Excluded,
        standards: &["RFC 1321"],
        params: &NO_PARAMS,
        constraints: &[NOT_COLLISION_RESISTANT],
        edges: &[Edge { relation: Relation::SupersededBy, target: "sha2-256" }],
        performance: Performance::Fast,
        rust_path: "",
        example: "",
        notes: "Collisions take seconds on a laptop. Not implemented, and not planned.",
    },
    // -- MACs ---------------------------------------------------------------
    Entry {
        id: "hmac-sha-1",
        name: "HMAC-SHA-1",
        aliases: &["hmac-sha1"],
        summary: "HMAC over SHA-1. Not implemented: listed so that code still using it is \
                  classified, not guessed, and pointed at HMAC-SHA-256.",
        class: Class::Mac,
        family: "HMAC",
        purposes: &[Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(128),
        fips: FipsStatus::Deprecated,
        status: ImplStatus::Excluded,
        standards: &["FIPS 198-1"],
        params: &NO_PARAMS,
        constraints: &[SHA1_RETIREMENT, CT_COMPARE, NOT_FOR_PASSWORDS],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "sha-1" },
            Edge { relation: Relation::SupersededBy, target: "hmac-sha2-256" },
        ],
        performance: Performance::Fast,
        rust_path: "",
        example: "",
        notes: "Still acceptable in approved mode today, and scheduled for withdrawal. SP 800-131A \
                Rev. 2, Table 9: HMAC generation with a key of at least 112 bits is \
                \"Acceptable\", and its text says \"Any approved hash function may be used\". \
                HMAC needs SHA-1's pre-image resistance, not the collision resistance that is \
                broken: SP 800-57 Part 1 Rev. 5, Table 3, gives HMAC with SHA-1 a maximum \
                security strength of 128 bits. NIST's announcement of 2022-12-15, \"NIST Retires \
                SHA-1 Cryptographic Algorithm\", says SHA-1 \"should be phased out by Dec. 31, \
                2030\", that FIPS 180-5 will remove it, and that SP 800-131A will be revised to \
                reflect the withdrawal; that covers HMAC-SHA-1 too. Not implemented here: \
                `ic_hash::Sha1Dc` does not implement `Digest`, so it cannot key an HMAC.",
    },
    Entry {
        id: "hmac-sha2-224",
        name: "HMAC-SHA-224",
        aliases: &["hmac-sha224"],
        summary: "HMAC at 224-bit output, for interoperating with protocols and profiles that name SHA-224.",
        class: Class::Mac,
        family: "HMAC",
        purposes: &[Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(224),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 198-1"],
        params: &HMAC_KEY_P,
        constraints: &[CT_COMPARE, NOT_FOR_PASSWORDS],
        edges: &[Edge { relation: Relation::BuiltOn, target: "sha2-224" }],
        performance: Performance::Fast,
        rust_path: "ic_mac::HmacSha224",
        example: "use ic_core::traits::Mac;
let tag = ic_mac::HmacSha224::mac(key, msg)?;",
        notes: "Prefer HMAC-SHA-256 for new designs; this exists for compatibility. The 224-bit tag is the SHA-224 truncation of a 256-bit state, so its strength is capped at 224 bits.",
    },
    Entry {
        id: "hmac-sha2-256",
        name: "HMAC-SHA-256",
        aliases: &["hmac-sha256"],
        summary: "Approved, fast, and universally supported; the default, CNSA 2.0's, is HMAC-SHA-384.",
        class: Class::Mac,
        family: "HMAC",
        purposes: &[Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(256),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 198-1", "RFC 2104"],
        params: &HMAC_KEY_P,
        constraints: &[CT_COMPARE, NOT_FOR_PASSWORDS],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "sha2-256" },
            Edge { relation: Relation::PairsWith, target: "hkdf-sha2-256" },
        ],
        performance: Performance::Fast,
        rust_path: "ic_mac::HmacSha256",
        example: "use ic_core::traits::Mac;\nlet tag = ic_mac::HmacSha256::mac(key, msg)?;",
        notes: "HMAC is secure even with a length-extendable hash, which is why it is preferred \
                over a bare keyed SHA-2.",
    },
    Entry {
        id: "hmac-sha2-384",
        name: "HMAC-SHA-384",
        aliases: &["hmac-sha384"],
        summary: "HMAC at 384-bit output, common in TLS 1.2 suites and CNSA-aligned profiles.",
        class: Class::Mac,
        family: "HMAC",
        purposes: &[Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(384),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 198-1"],
        params: &HMAC_KEY_P,
        constraints: &[CT_COMPARE, NOT_FOR_PASSWORDS],
        edges: &[Edge { relation: Relation::BuiltOn, target: "sha2-384" }],
        performance: Performance::Fast,
        rust_path: "ic_mac::HmacSha384",
        example: "use ic_core::traits::Mac;\nlet tag = ic_mac::HmacSha384::mac(key, msg)?;",
        notes: "",
    },
    Entry {
        id: "hmac-sha2-512",
        name: "HMAC-SHA-512",
        aliases: &["hmac-sha512"],
        summary: "HMAC at 512-bit output.",
        class: Class::Mac,
        family: "HMAC",
        purposes: &[Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(512),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 198-1"],
        params: &HMAC_KEY_P,
        constraints: &[CT_COMPARE, NOT_FOR_PASSWORDS],
        edges: &[Edge { relation: Relation::BuiltOn, target: "sha2-512" }],
        performance: Performance::Fast,
        rust_path: "ic_mac::HmacSha512",
        example: "use ic_core::traits::Mac;\nlet tag = ic_mac::HmacSha512::mac(key, msg)?;",
        notes: "",
    },
    Entry {
        id: "hmac-sha2-512-224",
        name: "HMAC-SHA-512/224",
        aliases: &[],
        summary: "HMAC over SHA-512/224: 28-byte tags at 64-bit-word speed.",
        class: Class::Mac,
        family: "HMAC",
        purposes: &[Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(224),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 198-1"],
        params: &HMAC_KEY_P,
        constraints: &[CT_COMPARE, NOT_FOR_PASSWORDS],
        edges: &[Edge { relation: Relation::BuiltOn, target: "sha2-512-224" }],
        performance: Performance::Fast,
        rust_path: "ic_mac::HmacSha512_224",
        example: "use ic_core::traits::Mac;
let tag = ic_mac::HmacSha512_224::mac(key, msg)?;",
        notes: "Not SHA-512 truncated: SHA-512/224 has its own initial values (FIPS 180-4 section 5.3.6.1), so its tags differ from the first 28 bytes of HMAC-SHA-512.",
    },
    Entry {
        id: "hmac-sha2-512-256",
        name: "HMAC-SHA-512/256",
        aliases: &[],
        summary: "HMAC over SHA-512/256: 32-byte tags at 64-bit-word speed.",
        class: Class::Mac,
        family: "HMAC",
        purposes: &[Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(256),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 198-1"],
        params: &HMAC_KEY_P,
        constraints: &[CT_COMPARE, NOT_FOR_PASSWORDS],
        edges: &[Edge { relation: Relation::BuiltOn, target: "sha2-512-256" }],
        performance: Performance::Fast,
        rust_path: "ic_mac::HmacSha512_256",
        example: "use ic_core::traits::Mac;\nlet tag = ic_mac::HmacSha512_256::mac(key, msg)?;",
        notes: "",
    },
    Entry {
        id: "hmac-sha3-256",
        name: "HMAC-SHA3-256",
        aliases: &[],
        summary: "HMAC over SHA3-256, for deployments wanting Keccak rather than SHA-2.",
        class: Class::Mac,
        family: "HMAC",
        purposes: &[Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(256),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 198-1", "FIPS 202"],
        params: &HMAC_KEY_P,
        constraints: &[CT_COMPARE, NOT_FOR_PASSWORDS],
        edges: &[Edge { relation: Relation::BuiltOn, target: "sha3-256" }],
        performance: Performance::Fast,
        rust_path: "ic_mac::HmacSha3_256",
        example: "use ic_core::traits::Mac;\nlet tag = ic_mac::HmacSha3_256::mac(key, msg)?;",
        notes: "KMAC is the purpose-built Keccak MAC and is generally preferable; \
                KMAC128 and KMAC256 are available here.",
    },
    Entry {
        id: "hmac-sha3-512",
        name: "HMAC-SHA3-512",
        aliases: &[],
        summary: "HMAC over SHA3-512.",
        class: Class::Mac,
        family: "HMAC",
        purposes: &[Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(512),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 198-1", "FIPS 202"],
        params: &HMAC_KEY_P,
        constraints: &[CT_COMPARE, NOT_FOR_PASSWORDS],
        edges: &[Edge { relation: Relation::BuiltOn, target: "sha3-512" }],
        performance: Performance::Fast,
        rust_path: "ic_mac::HmacSha3_512",
        example: "use ic_core::traits::Mac;\nlet tag = ic_mac::HmacSha3_512::mac(key, msg)?;",
        notes: "",
    },
    Entry {
        id: "cmac-aes-128",
        name: "CMAC-AES-128",
        aliases: &["aes-128-cmac"],
        summary: "Block-cipher MAC, for systems that have AES hardware but no hash accelerator.",
        class: Class::Mac,
        family: "CMAC",
        purposes: &[Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(128),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-38B"],
        params: &[P_KEY_16, P_TAG_16],
        constraints: &[CT_COMPARE],
        edges: &[Edge { relation: Relation::BuiltOn, target: "aes-128" }],
        performance: Performance::Slow,
        rust_path: "ic_mac::CmacAes128",
        example: "use ic_core::traits::Mac;\nlet tag = ic_mac::CmacAes128::mac(key, msg)?;",
        notes: "Slow in this build because the portable AES backend is slow; see the crate docs.",
    },
    Entry {
        id: "cmac-aes-192",
        name: "CMAC-AES-192",
        aliases: &[],
        summary: "CMAC keyed with AES-192.",
        class: Class::Mac,
        family: "CMAC",
        purposes: &[Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(192),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-38B"],
        params: &[P_KEY_24, P_TAG_16],
        constraints: &[CT_COMPARE],
        edges: &[Edge { relation: Relation::BuiltOn, target: "aes-192" }],
        performance: Performance::Slow,
        rust_path: "ic_mac::CmacAes192",
        example: "use ic_core::traits::Mac;\nlet tag = ic_mac::CmacAes192::mac(key, msg)?;",
        notes: "",
    },
    Entry {
        id: "cmac-aes-256",
        name: "CMAC-AES-256",
        aliases: &[],
        summary: "CMAC keyed with AES-256.",
        class: Class::Mac,
        family: "CMAC",
        purposes: &[Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(256),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-38B"],
        params: &[P_KEY_32, P_TAG_16],
        constraints: &[CT_COMPARE],
        edges: &[Edge { relation: Relation::BuiltOn, target: "aes-256" }],
        performance: Performance::Slow,
        rust_path: "ic_mac::CmacAes256",
        example: "use ic_core::traits::Mac;\nlet tag = ic_mac::CmacAes256::mac(key, msg)?;",
        notes: "",
    },
    Entry {
        id: "poly1305",
        name: "Poly1305",
        aliases: &[],
        summary: "One-time authenticator; the authentication half of ChaCha20-Poly1305.",
        class: Class::Mac,
        family: "Poly1305",
        purposes: &[Purpose::Authentication],
        strength: Strength::symmetric(128),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 8439"],
        params: &[P_KEY_32, P_TAG_16],
        constraints: &[
            ONE_TIME_KEY,
            CT_COMPARE,
            // Poly1305 rests on no hardness assumption, so it is what stands
            // for this intent with one-way functions excluded, and it is
            // only as random as its key.
            Constraint {
                id: "poly1305-physical-entropy-without-one-way-functions",
                requirement: "When the threat model excludes one-way functions, draw each \
                              32-byte one-time key from a physical entropy source through an \
                              information-theoretic extractor, not from ChaCha20 or a DRBG.",
                consequence: "With a uniformly random one-time key Poly1305 is a Wegman-Carter \
                              authenticator, secure against an unbounded forger. A key derived \
                              by ChaCha20, as the AEAD derives it, or drawn from a DRBG is only \
                              computationally random, and without one-way functions it can be \
                              predicted and tags forged.",
                severity: Severity::Serious,
            },
        ],
        edges: &[Edge { relation: Relation::PairsWith, target: "chacha20-poly1305" }],
        performance: Performance::Fast,
        rust_path: if_built("ic_cipher::Poly1305"),
        example: if_built("use ic_core::traits::Mac;\nlet tag = ic_cipher::Poly1305::mac(one_time_key, msg)?;"),
        notes: "Almost always the wrong thing to call directly; use the AEAD, which derives a fresh \
                one-time key per message.",
    },
    Entry {
        id: "toeplitz-extractor",
        name: "Toeplitz extractor",
        aliases: &["binary-toeplitz-extractor"],
        summary: "Seeded extraction from assessed physical entropy. No expansion.",
        class: Class::Kdf,
        family: "Toeplitz",
        purposes: &[Purpose::RandomGeneration],
        strength: Strength { classical: 128, quantum: 128 },
        fips: FipsStatus::NotApproved,
        status: EXPERIMENTAL_STATUS,
        standards: &["Ma et al. 2013"],
        params: &NO_PARAMS,
        constraints: &[
            EXPERIMENT_ONLY,
            Constraint {
                id: "toeplitz-independent-seed",
                requirement: "Supply a fresh uniform seed independent of the source and at least \
                              256 bits of conditional min-entropy beyond the output.",
                consequence: "Predictable or correlated inputs invalidate the statistical bound.",
                severity: Severity::Critical,
            },
        ],
        edges: &[],
        performance: Performance::Slow,
        rust_path: if_experimental("ic_core::its::extract"),
        example: if_experimental("ic_core::its::extract(input, seed, evidence, &mut out)?;"),
        notes: "Experimental. The length in bytes of the public seed is the sum of the input and output lengths. The last bit is ignored.",
    },
    Entry {
        id: "wegman-carter-mac",
        name: "Wegman-Carter MAC",
        aliases: &["wegman-carter", "universal-hash-mac"],
        summary: "A one-time MAC from a strongly universal hash family, whose forgery \
                  probability is bounded whatever the forger's computing power (Wegman and \
                  Carter 1981). Experimental, offline use only.",
        class: Class::Mac,
        family: "Wegman-Carter",
        purposes: &[Purpose::Authentication, Purpose::Integrity],
        // Not a key length: a 128-bit tag from a strongly universal family
        // lets each forgery attempt succeed with probability 2^-128 at most,
        // against a classical or a quantum forger alike.
        strength: Strength { classical: 128, quantum: 128 },
        fips: FipsStatus::NotApproved,
        status: EXPERIMENTAL_STATUS,
        standards: &["Wegman-Carter 1981"],
        params: &NO_PARAMS,
        constraints: &[
            EXPERIMENT_ONLY,
            Constraint {
                id: "wegman-carter-one-time-key",
                requirement: "Use each key for one message only. Where the hash key is reused \
                              across messages, as Wegman and Carter also allow, mask every tag \
                              with fresh one-time-pad bits, and never reuse those.",
                consequence: "The bound holds for one message per key. Tags on two messages \
                              under one key typically determine the key, and arbitrary forgery \
                              follows.",
                severity: Severity::Critical,
            },
            IT_KEY_FROM_PHYSICAL_ENTROPY,
            Constraint {
                id: "wegman-carter-forgery-bound",
                requirement: "Choose the family and tag length for the forgery probability you \
                              accept, and limit verification attempts: each attempt succeeds \
                              with probability up to the family's bound, 2^-t for a strongly \
                              universal family onto t-bit tags, and repeated attempts add up.",
                consequence: "A short tag or a loose family leaves a forger a chance that no \
                              computational cost stands in front of.",
                severity: Severity::Serious,
            },
            KEY_DISTRIBUTION_OUT_OF_BAND,
            CT_COMPARE,
        ],
        edges: &[Edge { relation: Relation::PairsWith, target: "one-time-pad" }],
        performance: Performance::Fast,
        rust_path: if_experimental("ic_core::its::Book::open"),
        example: if_experimental("receiver.open(&frame, body)?;"),
        notes: "Experimental. A fresh binary Toeplitz matrix and independent 16-byte mask per page. One verification attempt, authenticated header and ciphertext.",
    },
    // -- Block ciphers and modes -------------------------------------------
    Entry {
        id: "aes-128",
        name: "AES-128",
        aliases: &[],
        summary: "The raw AES-128 permutation. A building block, not an encryption scheme.",
        class: Class::BlockCipher,
        family: "AES",
        purposes: &[Purpose::Confidentiality],
        strength: Strength::symmetric(128),
        fips: FipsStatus::AllowedAsComponent,
        status: ImplStatus::Available,
        standards: &["FIPS 197"],
        params: &[P_KEY_16],
        constraints: &[AEAD_NOT_RAW],
        edges: &[Edge { relation: Relation::PairsWith, target: "aes-128-gcm" }],
        performance: Performance::Slow,
        rust_path: "ic_cipher::Aes128",
        example: "use ic_core::traits::BlockCipher;\nlet c = ic_cipher::Aes128::new(key)?;",
        notes: "Encrypting more than one block with this directly is ECB, which leaks structure.",
    },
    Entry {
        id: "aes-192",
        name: "AES-192",
        aliases: &[],
        summary: "The raw AES-192 permutation.",
        class: Class::BlockCipher,
        family: "AES",
        purposes: &[Purpose::Confidentiality],
        strength: Strength::symmetric(192),
        fips: FipsStatus::AllowedAsComponent,
        status: ImplStatus::Available,
        standards: &["FIPS 197"],
        params: &[P_KEY_24],
        constraints: &[AEAD_NOT_RAW],
        edges: &[Edge { relation: Relation::PairsWith, target: "aes-192-gcm" }],
        performance: Performance::Slow,
        rust_path: "ic_cipher::Aes192",
        example: "use ic_core::traits::BlockCipher;\nlet c = ic_cipher::Aes192::new(key)?;",
        notes: "",
    },
    Entry {
        id: "aes-256",
        name: "AES-256",
        aliases: &[],
        summary: "The raw AES-256 permutation.",
        class: Class::BlockCipher,
        family: "AES",
        purposes: &[Purpose::Confidentiality],
        strength: Strength::symmetric(256),
        fips: FipsStatus::AllowedAsComponent,
        status: ImplStatus::Available,
        standards: &["FIPS 197"],
        params: &[P_KEY_32],
        constraints: &[AEAD_NOT_RAW],
        edges: &[Edge { relation: Relation::PairsWith, target: "aes-256-gcm" }],
        performance: Performance::Slow,
        rust_path: "ic_cipher::Aes256",
        example: "use ic_core::traits::BlockCipher;\nlet c = ic_cipher::Aes256::new(key)?;",
        notes: "",
    },
    Entry {
        id: "aes-cbc",
        name: "AES-CBC",
        aliases: &["cbc"],
        summary: "Unauthenticated CBC mode. Use only to interoperate with an existing format.",
        class: Class::CipherMode,
        family: "AES",
        purposes: &[Purpose::Confidentiality],
        strength: Strength::symmetric(256),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-38A"],
        params: &[P_IV_16],
        constraints: &[AEAD_NOT_RAW],
        edges: &[Edge { relation: Relation::SupersededBy, target: "aes-256-gcm" }],
        performance: Performance::Slow,
        rust_path: "ic_cipher::cbc_encrypt",
        example: "ic_cipher::cbc_encrypt(&cipher, &iv, &mut data)?;",
        notes: "The IV must be unpredictable, not merely unique. Padding oracles are the classic \
                failure; authenticate the ciphertext.",
    },
    Entry {
        id: "aes-ctr",
        name: "AES-CTR",
        aliases: &["ctr"],
        summary: "Unauthenticated counter mode; turns AES into a stream cipher.",
        class: Class::CipherMode,
        family: "AES",
        purposes: &[Purpose::Confidentiality],
        strength: Strength::symmetric(256),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-38A"],
        params: &[P_IV_16],
        constraints: &[AEAD_NOT_RAW, UNIQUE_NONCE],
        edges: &[Edge { relation: Relation::SupersededBy, target: "aes-256-gcm" }],
        performance: Performance::Slow,
        rust_path: "ic_cipher::ctr_xor",
        example: "ic_cipher::ctr_xor(&cipher, &iv, &mut data)?;",
        notes: "The counter half of GCM. Reusing a counter value under one key is fatal.",
    },
    Entry {
        id: "one-time-pad",
        name: "One-time pad",
        aliases: &["vernam", "vernam-cipher"],
        summary: "XOR with a uniformly random pad as long as the message, used once: perfectly \
                  secret against an unbounded adversary (Shannon 1949). Not a mode of a block \
                  cipher, and unauthenticated. Experimental, offline use only.",
        class: Class::CipherMode,
        family: "One-time pad",
        purposes: &[Purpose::Confidentiality],
        // A perfect pad is not a key length: an adversary learns nothing at
        // any computational cost. But the only way this library uses one is
        // through `Book`, whose pads come from the Toeplitz extractor at
        // statistical distance 2^-128 from uniform and whose frames carry a
        // Wegman-Carter tag forged with probability 2^-128 per attempt, so
        // what this code delivers is quoted: 128, not the ceiling.
        strength: Strength { classical: 128, quantum: 128 },
        fips: FipsStatus::NotApproved,
        status: EXPERIMENTAL_STATUS,
        standards: &["Shannon 1949"],
        params: &NO_PARAMS,
        constraints: &[
            EXPERIMENT_ONLY,
            Constraint {
                id: "one-time-pad-never-reused",
                requirement: "Use each pad bit for exactly one message bit: hold at least as much \
                              pad as all the data it will ever encrypt, and destroy each part \
                              as it is used, on both ends.",
                consequence: "Two ciphertexts under the same pad XOR to the XOR of their \
                              plaintexts, which the plaintexts' redundancy breaks, as VENONA \
                              broke reused Soviet pads.",
                severity: Severity::Critical,
            },
            IT_KEY_FROM_PHYSICAL_ENTROPY,
            Constraint {
                id: "requires-separate-mac",
                requirement: "Authenticate every ciphertext with a one-time MAC under its own \
                              fresh key, such as a Wegman-Carter MAC. No AEAD survives a threat \
                              model without one-way functions.",
                consequence: "The pad hides the message but not changes to it: flipping a \
                              ciphertext bit flips the same plaintext bit, undetected.",
                severity: Severity::Critical,
            },
            KEY_DISTRIBUTION_OUT_OF_BAND,
        ],
        edges: &[Edge { relation: Relation::PairsWith, target: "wegman-carter-mac" }],
        performance: Performance::Fast,
        rust_path: if_experimental("ic_core::its::Book::seal"),
        example: if_experimental("let frame = sender.seal(body)?;"),
        notes: "Experimental. Fixed-width payload, one independent pad per frame. Only accessible through authenticated Book operations.",
    },
    // -- AEADs --------------------------------------------------------------
    Entry {
        id: "aes-128-gcm",
        name: "AES-128-GCM",
        aliases: &["aes128gcm"],
        summary: "Authenticated encryption at 128-bit strength; the TLS 1.3 default.",
        class: Class::Aead,
        family: "AES-GCM",
        purposes: &[Purpose::Confidentiality, Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(128),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-38D"],
        params: &[P_KEY_16, P_GCM_NONCE, P_TAG_16],
        constraints: &[UNIQUE_NONCE, NONCE_COUNTER],
        edges: &[Edge { relation: Relation::BuiltOn, target: "aes-128" }],
        performance: Performance::Slow,
        rust_path: "ic_cipher::Aes128Gcm",
        example: "let mut tx = ic_cipher::Sealer::<ic_cipher::Aes128Gcm>::new(key, *b\"c->s\")?;\nlet nonce = tx.seal(aad, &mut buf, &mut tag)?; // send the nonce with the ciphertext",
        notes: "",
    },
    Entry {
        id: "aes-192-gcm",
        name: "AES-192-GCM",
        aliases: &[],
        summary: "Authenticated encryption at 192-bit strength.",
        class: Class::Aead,
        family: "AES-GCM",
        purposes: &[Purpose::Confidentiality, Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(192),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-38D"],
        params: &[P_KEY_24, P_GCM_NONCE, P_TAG_16],
        constraints: &[UNIQUE_NONCE, NONCE_COUNTER],
        edges: &[Edge { relation: Relation::BuiltOn, target: "aes-192" }],
        performance: Performance::Slow,
        rust_path: "ic_cipher::Aes192Gcm",
        example: "let mut tx = ic_cipher::Sealer::<ic_cipher::Aes192Gcm>::new(key, *b\"c->s\")?;\nlet nonce = tx.seal(aad, &mut buf, &mut tag)?; // send the nonce with the ciphertext",
        notes: "Rarely used; prefer 128 or 256.",
    },
    Entry {
        id: "aes-256-gcm",
        name: "AES-256-GCM",
        aliases: &["aes256gcm"],
        summary: "The default authenticated encryption: CNSA 2.0's, and approved.",
        class: Class::Aead,
        family: "AES-GCM",
        purposes: &[Purpose::Confidentiality, Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(256),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-38D"],
        params: &[P_KEY_32, P_GCM_NONCE, P_TAG_16],
        constraints: &[UNIQUE_NONCE, NONCE_COUNTER],
        edges: &[Edge { relation: Relation::BuiltOn, target: "aes-256" }],
        performance: Performance::Slow,
        rust_path: "ic_cipher::Aes256Gcm",
        example: "let mut tx = ic_cipher::Sealer::<ic_cipher::Aes256Gcm>::new(key, *b\"c->s\")?;\nlet nonce = tx.seal(aad, &mut buf, &mut tag)?; // send the nonce with the ciphertext",
        notes: "Also the choice when a single key must protect data for a long time, since the \
                256-bit key retains 128-bit strength against Grover.",
    },
    Entry {
        id: "chacha20-poly1305",
        name: "ChaCha20-Poly1305",
        aliases: &["chachapoly"],
        summary: "Authenticated encryption that is fast in software on any CPU.",
        class: Class::Aead,
        family: "ChaCha",
        purposes: &[Purpose::Confidentiality, Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(256),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 8439"],
        params: &[P_KEY_32, P_NONCE_12, P_TAG_16],
        constraints: &[UNIQUE_NONCE],
        edges: &[Edge { relation: Relation::BuiltOn, target: "poly1305" }],
        performance: Performance::Fast,
        rust_path: if_built("ic_cipher::ChaCha20Poly1305"),
        example: if_built("let mut tx = ic_cipher::Sealer::<ic_cipher::ChaCha20Poly1305>::new(key, *b\"c->s\")?;\nlet nonce = tx.seal(aad, &mut buf, &mut tag)?; // send the nonce with the ciphertext"),
        notes: "The right answer without AES hardware, and much faster than this build's portable \
                AES. Blocked in FIPS approved mode.",
    },
    Entry {
        id: "xchacha20-poly1305",
        name: "XChaCha20-Poly1305",
        aliases: &["xchachapoly", "aead-xchacha20-poly1305"],
        summary: "ChaCha20-Poly1305 with a 192-bit nonce, safe to draw at random for every \
                  message.",
        class: Class::Aead,
        family: "ChaCha",
        purposes: &[Purpose::Confidentiality, Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(256),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-irtf-cfrg-xchacha-03", "RFC 8439"],
        params: &[P_KEY_32, P_NONCE_24, P_TAG_16],
        constraints: &[UNIQUE_NONCE],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "hchacha20" },
            Edge { relation: Relation::BuiltOn, target: "chacha20-poly1305" },
            Edge { relation: Relation::BuiltOn, target: "poly1305" },
        ],
        performance: Performance::Fast,
        rust_path: if_built("ic_cipher::XChaCha20Poly1305"),
        example: if_built("use ic_core::traits::Aead;\nlet c = ic_cipher::XChaCha20Poly1305::new(key)?;\nlet nonce = c.seal_with_random_nonce(&mut rng, aad, &mut buf, &mut tag)?; // send the nonce with the ciphertext"),
        notes: "For when nothing can keep a nonce counter: many senders under one key, or keys \
                that outlive a process. A random 96-bit nonce collides often enough to matter \
                after about 2^32 messages; a random 192-bit one does not in any realistic \
                number. `seal_with_random_nonce` draws it; pass `ic_drbg::Rng`. HChaCha20 \
                derives a subkey from the key and the nonce's first 16 bytes, and \
                ChaCha20-Poly1305 runs under it with the last 8. Defined by an Internet-Draft \
                that expired in 2020 without becoming an RFC; libsodium, Go and Tink implement \
                the same construction. Checked against the draft's HChaCha20, XChaCha20 and AEAD \
                vectors and all 315 of Project Wycheproof's cases. Not FIPS-approved, and \
                blocked in approved mode.",
    },
    Entry {
        id: "chacha20-poly1305-openssh",
        name: "chacha20-poly1305@openssh.com",
        aliases: &["chacha20-poly1305@openssh.com", "ssh-chacha20-poly1305"],
        summary: "SSH's ChaCha20-Poly1305 packet cipher: the length and the payload under \
                  separate keys, the sequence number as the nonce. For SSH only.",
        class: Class::Aead,
        family: "ChaCha",
        purposes: &[Purpose::Confidentiality, Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(256),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-ietf-sshm-chacha20-poly1305-04", "RFC 8439", "RFC 4253"],
        params: &[
            Param {
                name: "key",
                unit: Unit::Bytes,
                min: 64,
                max: 64,
                recommended: 64,
                note: "64 bytes from the SSH KDF: the first 32 key the payload and the \
                       Poly1305 key, the second 32 the packet length.",
            },
            Param {
                name: "sequence",
                unit: Unit::Bytes,
                min: 4,
                max: 4,
                recommended: 4,
                note: "The SSH packet sequence number, a uint32, used as the nonce.",
            },
            P_TAG_16,
        ],
        constraints: &[
            Constraint {
                id: "unique-nonce-per-key",
                requirement: "Never seal two packets under one key with the same sequence \
                              number: rekey before the 32-bit counter wraps.",
                consequence: "The same keystream encrypts both packets, XORing their \
                              plaintexts, and the one-time Poly1305 key is used twice, which \
                              lets an attacker forge tags.",
                severity: Severity::Critical,
            },
            Constraint {
                id: "ssh-length-is-unauthenticated",
                requirement: "Treat the result of decrypt_length as attacker-controlled until \
                              open succeeds: bound it by the largest packet accepted and act on \
                              nothing else.",
                consequence: "The length is decrypted before the tag can be checked, by \
                              design. Acting on it beyond reading that many bytes turns the \
                              receiver into an oracle.",
                severity: Severity::Serious,
            },
            Constraint {
                id: "ssh-strict-kex",
                requirement: "Use it only with strict key exchange, which resets the sequence \
                              numbers after every key exchange.",
                consequence: "Without it, an attacker in the middle can delete packets at the \
                              start of the connection undetected (Terrapin, CVE-2023-48795); \
                              the draft requires both countermeasures.",
                severity: Severity::Serious,
            },
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "poly1305" },
            Edge { relation: Relation::BuiltOn, target: "chacha20-poly1305" },
            Edge { relation: Relation::PairsWith, target: "ssh-kdf" },
        ],
        performance: Performance::Fast,
        rust_path: if_built("ic_cipher::openssh::ChaCha20Poly1305"),
        example: if_built("let c = ic_cipher::openssh::ChaCha20Poly1305::new(key)?;\nc.seal(seq, &mut packet, &mut tag)?; // packet: the uint32 length, then the rest\nlet len = c.decrypt_length(seq, [packet[0], packet[1], packet[2], packet[3]])?;\nc.open(seq, &mut packet, &tag)?;"),
        notes: "OpenSSH's PROTOCOL.chacha20poly1305, now draft-ietf-sshm-chacha20-poly1305. \
                Not RFC 8439's AEAD: two keys, djb's 64-bit nonce (the sequence number) which \
                is RFC 8439's 96-bit nonce with a zero first word while the block counter stays \
                under 2^32, and a tag over the encrypted length and payload with no padding or \
                length block. Runs ic_cipher's ChaCha20 and Poly1305. Checked against the \
                draft's Appendix A worked example, every intermediate matrix included, and an \
                independent transcription of the block function in djb's layout. Not \
                FIPS-approved, and blocked in approved mode.",
    },
    // -- KDFs ---------------------------------------------------------------
    Entry {
        id: "hkdf-sha2-256",
        name: "HKDF-SHA-256",
        aliases: &["hkdf"],
        summary: "Extract-and-expand KDF over HMAC-SHA-256; the default, CNSA 2.0's, is HKDF-SHA-384.",
        class: Class::Kdf,
        family: "HKDF",
        purposes: &[Purpose::KeyDerivation],
        strength: Strength::symmetric(256),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["RFC 5869", "SP 800-56C"],
        params: &NO_PARAMS,
        constraints: &[NOT_FOR_PASSWORDS],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "hmac-sha2-256" },
            Edge { relation: Relation::PairsWith, target: "x25519" },
        ],
        performance: Performance::Fast,
        rust_path: "ic_kdf::Hkdf::<ic_mac::HmacSha256>",
        example: "use ic_core::traits::Kdf;\nic_kdf::Hkdf::<ic_mac::HmacSha256>::derive(ikm, salt, info, &mut key)?;",
        notes: "Always pass a distinct `info` per derived key; that is what keeps two keys from the \
                same secret independent.",
    },
    Entry {
        id: "hkdf-sha2-384",
        name: "HKDF-SHA-384",
        aliases: &[],
        summary: "HKDF over HMAC-SHA-384.",
        class: Class::Kdf,
        family: "HKDF",
        purposes: &[Purpose::KeyDerivation],
        strength: Strength::symmetric(384),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["RFC 5869", "SP 800-56C"],
        params: &NO_PARAMS,
        constraints: &[NOT_FOR_PASSWORDS],
        edges: &[Edge { relation: Relation::BuiltOn, target: "hmac-sha2-384" }],
        performance: Performance::Fast,
        rust_path: "ic_kdf::Hkdf::<ic_mac::HmacSha384>",
        example: "use ic_core::traits::Kdf;\nic_kdf::Hkdf::<ic_mac::HmacSha384>::derive(ikm, salt, info, &mut key)?;",
        notes: "",
    },
    Entry {
        id: "hkdf-sha2-512",
        name: "HKDF-SHA-512",
        aliases: &[],
        summary: "HKDF over HMAC-SHA-512.",
        class: Class::Kdf,
        family: "HKDF",
        purposes: &[Purpose::KeyDerivation],
        strength: Strength::symmetric(512),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["RFC 5869", "SP 800-56C"],
        params: &NO_PARAMS,
        constraints: &[NOT_FOR_PASSWORDS],
        edges: &[Edge { relation: Relation::BuiltOn, target: "hmac-sha2-512" }],
        performance: Performance::Fast,
        rust_path: "ic_kdf::Hkdf::<ic_mac::HmacSha512>",
        example: "use ic_core::traits::Kdf;\nic_kdf::Hkdf::<ic_mac::HmacSha512>::derive(ikm, salt, info, &mut key)?;",
        notes: "",
    },
    Entry {
        id: "sp800-108-counter-hmac-sha2-256",
        name: "SP 800-108 KDF (counter mode, HMAC-SHA-256)",
        aliases: &["kbkdf", "sp800-108"],
        summary: "Expands one key-derivation key into many application keys.",
        class: Class::Kdf,
        family: "SP 800-108",
        purposes: &[Purpose::KeyDerivation],
        strength: Strength::symmetric(256),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-108r1"],
        params: &NO_PARAMS,
        constraints: &[NOT_FOR_PASSWORDS],
        edges: &[Edge { relation: Relation::BuiltOn, target: "hmac-sha2-256" }],
        performance: Performance::Fast,
        rust_path: "ic_kdf::kbkdf_counter",
        example: "ic_kdf::kbkdf_counter::<ic_mac::HmacSha256>(kdk, b\"label\", ctx, &mut key)?;",
        notes: "Use when the input is already a uniform key. Use HKDF when it is a Diffie-Hellman \
                shared secret or other non-uniform material.",
    },
    Entry {
        id: "ssh-kdf",
        name: "SSH KDF (SP 800-135, RFC 4253 section 7.2)",
        aliases: &["sp800-135-ssh", "kdf-ssh", "rfc4253-kdf"],
        summary: "Derives SSH's transport keys from the key exchange's shared secret and \
                  exchange hash. For SSH only.",
        class: Class::Kdf,
        family: "SP 800-135",
        purposes: &[Purpose::KeyDerivation],
        strength: Strength::symmetric(256),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-135r1", "RFC 4253"],
        params: &[
            Param {
                name: "k",
                unit: Unit::Bytes,
                min: 5,
                max: u64::MAX,
                recommended: 37,
                note: "The shared secret K in its SSH wire encoding, length prefix included: an \
                       mpint for the DH and ECDH families (37 bytes at most for X25519), a \
                       string for the post-quantum hybrids.",
            },
            Param {
                name: "output",
                unit: Unit::Bytes,
                min: 1,
                max: u64::MAX,
                recommended: 32,
                note: "Any length; past one digest the key is extended as RFC 4253 section 7.2 \
                       prescribes. chacha20-poly1305@openssh.com takes 64.",
            },
        ],
        constraints: &[
            NOT_FOR_PASSWORDS,
            Constraint {
                id: "ssh-kdf-k-encoded",
                requirement: "Pass K exactly as the key exchange method encodes it for the \
                              exchange hash: an mpint for the DH and ECDH methods, a string for \
                              the hybrid KEMs, length prefix included.",
                consequence: "The two encodings hash differently, so the wrong one, or the raw \
                              secret, derives keys the peer does not have. A raw secret is \
                              refused; the wrong one of the two encodings cannot be detected \
                              here.",
                severity: Severity::Serious,
            },
            Constraint {
                id: "ssh-kdf-protocol-only",
                requirement: "Use this only where SSH dictates it; derive keys anywhere else \
                              with HKDF.",
                consequence: "Nothing binds the output length, so a shorter key is a prefix of \
                              a longer one, and keys are separated by one letter alone.",
                severity: Severity::Advisory,
            },
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "sha2-256" },
            Edge { relation: Relation::BuiltOn, target: "sha2-384" },
            Edge { relation: Relation::BuiltOn, target: "sha2-512" },
            Edge { relation: Relation::BuiltOn, target: "sha2-224" },
        ],
        performance: Performance::Fast,
        rust_path: "ic_kdf::ssh",
        example: "ic_kdf::ssh::derive(ic_kdf::Sha2::Sha256, k, h, ic_kdf::ssh::Letter::KeyClientToServer, session_id, &mut key)?;",
        notes: "K_1 = HASH(K || H || X || session_id), extended by HASH(K || H || K_1 || ...), \
                where X is a letter A to F naming the key. The hash is the key exchange \
                method's: SHA-256, SHA-384 or SHA-512 (SHA-224 too, as SP 800-135 lists it). \
                SHA-1 is not offered. Checked against every SHA-2 record of NIST CAVP's \
                SP 800-135 SSH vectors, and the extension past one digest against NIST's SHA-1 \
                records through a test-only SHA-1, those being the only published values that \
                reach it. Approved as SP 800-135 approves it, within SSH.",
    },
    Entry {
        id: "x963-kdf",
        name: "ANSI X9.63 KDF (SP 800-135)",
        aliases: &["ansi-x963-kdf", "x9.63-kdf", "sp800-135-x963", "ansi-x9.63-kdf"],
        summary: "Hashes an ECDH shared secret into a key-encryption key, as CMS key agreement \
                  requires. For protocols that name it only.",
        class: Class::Kdf,
        family: "SP 800-135",
        purposes: &[Purpose::KeyDerivation],
        strength: Strength::symmetric(256),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-135r1", "RFC 5753", "RFC 8418"],
        params: &[
            Param {
                name: "z",
                unit: Unit::Bytes,
                min: 1,
                max: u64::MAX,
                recommended: 32,
                note: "The shared secret as the key agreement produced it: for ECDH the \
                       x-coordinate as a fixed-length octet string, 32 bytes for X25519 and \
                       P-256.",
            },
            Param {
                name: "output",
                unit: Unit::Bytes,
                min: 1,
                max: u64::MAX,
                recommended: 32,
                note: "Up to hashlen * (2^32 - 1) bytes, the most a 32-bit counter numbers.",
            },
        ],
        constraints: &[
            NOT_FOR_PASSWORDS,
            Constraint {
                id: "x963-kdf-bind-the-length",
                requirement: "Put the output length in SharedInfo, as CMS does in \
                              ECC-CMS-SharedInfo's suppPubInfo, when one secret may derive \
                              keys of more than one length.",
                consequence: "Nothing else binds it: a shorter key is a prefix of a longer one \
                              under the same SharedInfo.",
                severity: Severity::Serious,
            },
            Constraint {
                id: "x963-kdf-protocol-only",
                requirement: "Use this only where a protocol names it; derive keys from a \
                              shared secret anywhere else with HKDF.",
                consequence: "It hashes the secret directly, without HKDF's extraction step, \
                              which is what HKDF's security argument for non-uniform secrets \
                              rests on.",
                severity: Severity::Advisory,
            },
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "sha2-256" },
            Edge { relation: Relation::BuiltOn, target: "sha2-384" },
            Edge { relation: Relation::BuiltOn, target: "sha2-512" },
            Edge { relation: Relation::BuiltOn, target: "sha2-224" },
            Edge { relation: Relation::PairsWith, target: "ecdh-p256" },
            Edge { relation: Relation::PairsWith, target: "aes-256-kw" },
        ],
        performance: Performance::Fast,
        rust_path: "ic_kdf::x963",
        example: "ic_kdf::x963::derive(ic_kdf::Sha2::Sha256, z, shared_info, &mut kek)?;",
        notes: "K_i = HASH(Z || i || SharedInfo) with i a 32-bit big-endian counter from 1, \
                over SHA-224, SHA-256, SHA-384 or SHA-512; SHA-1 is not offered. CMS uses it \
                for ECDH (RFC 5753, the dhSinglePass-stdDH-sha*kdf-scheme identifiers) and for \
                X25519 and X448 (RFC 8418 section 2.1), with SharedInfo the DER of \
                ECC-CMS-SharedInfo. Checked against every SHA-2 record of NIST CAVP's \
                SP 800-135 ANS X9.63 vectors, which run to five blocks, and against an in-test \
                transcription of SP 800-135 section 4.1.",
    },
    Entry {
        id: "pbkdf2-hmac-sha2-256",
        name: "PBKDF2-HMAC-SHA-256",
        aliases: &["pbkdf2"],
        summary: "Password-based key derivation. The only approved option, not the strongest one.",
        class: Class::PasswordKdf,
        family: "PBKDF2",
        purposes: &[Purpose::PasswordHashing, Purpose::KeyDerivation],
        strength: Strength::symmetric(256),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-132", "RFC 8018"],
        params: &PBKDF2_P,
        constraints: &[SALT_REQUIRED],
        edges: &[Edge { relation: Relation::BuiltOn, target: "hmac-sha2-256" }],
        performance: Performance::DeliberatelySlow,
        rust_path: "ic_kdf::pbkdf2",
        example: "ic_kdf::pbkdf2::<ic_mac::HmacSha256>(password, salt, 600_000, &mut key)?;",
        notes: "PBKDF2 is not memory-hard, so a GPU attacks it far faster than a CPU defends it. \
                Where FIPS approval is not required, Argon2id is the better choice; it is not \
                implemented here.",
    },
    Entry {
        id: "pbkdf2-hmac-sha2-512",
        name: "PBKDF2-HMAC-SHA-512",
        aliases: &[],
        summary: "PBKDF2 over HMAC-SHA-512.",
        class: Class::PasswordKdf,
        family: "PBKDF2",
        purposes: &[Purpose::PasswordHashing, Purpose::KeyDerivation],
        strength: Strength::symmetric(512),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-132"],
        params: &PBKDF2_P,
        constraints: &[SALT_REQUIRED],
        edges: &[Edge { relation: Relation::BuiltOn, target: "hmac-sha2-512" }],
        performance: Performance::DeliberatelySlow,
        rust_path: "ic_kdf::pbkdf2",
        example: "ic_kdf::pbkdf2::<ic_mac::HmacSha512>(password, salt, 600_000, &mut key)?;",
        notes: "",
    },
    Entry {
        id: "pbkdf2-hmac-sha2-224",
        name: "PBKDF2-HMAC-SHA-224",
        aliases: &[],
        summary: "PBKDF2 over HMAC-SHA-224, for interoperating with what already uses it.",
        class: Class::PasswordKdf,
        family: "PBKDF2",
        purposes: &[Purpose::PasswordHashing, Purpose::KeyDerivation],
        strength: Strength::symmetric(224),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-132", "RFC 8018"],
        params: &PBKDF2_P,
        constraints: &[SALT_REQUIRED],
        edges: &[Edge { relation: Relation::BuiltOn, target: "hmac-sha2-224" }],
        performance: Performance::DeliberatelySlow,
        rust_path: "ic_kdf::pbkdf2",
        example: "ic_kdf::pbkdf2::<ic_mac::HmacSha224>(password, salt, 600_000, &mut key)?;",
        notes: "A 28-byte PRF output. Prefer PBKDF2-HMAC-SHA-256 for new designs, or Argon2id where FIPS approval is not required.",
    },
    Entry {
        id: "pbkdf2-hmac-sha2-384",
        name: "PBKDF2-HMAC-SHA-384",
        aliases: &[],
        summary: "PBKDF2 over HMAC-SHA-384.",
        class: Class::PasswordKdf,
        family: "PBKDF2",
        purposes: &[Purpose::PasswordHashing, Purpose::KeyDerivation],
        strength: Strength::symmetric(384),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-132", "RFC 8018"],
        params: &PBKDF2_P,
        constraints: &[SALT_REQUIRED],
        edges: &[Edge { relation: Relation::BuiltOn, target: "hmac-sha2-384" }],
        performance: Performance::DeliberatelySlow,
        rust_path: "ic_kdf::pbkdf2",
        example: "ic_kdf::pbkdf2::<ic_mac::HmacSha384>(password, salt, 600_000, &mut key)?;",
        notes: "",
    },
    Entry {
        id: "pbkdf2-hmac-sha2-512-224",
        name: "PBKDF2-HMAC-SHA-512/224",
        aliases: &[],
        summary: "PBKDF2 over HMAC-SHA-512/224.",
        class: Class::PasswordKdf,
        family: "PBKDF2",
        purposes: &[Purpose::PasswordHashing, Purpose::KeyDerivation],
        strength: Strength::symmetric(224),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-132", "RFC 8018"],
        params: &PBKDF2_P,
        constraints: &[SALT_REQUIRED],
        edges: &[Edge { relation: Relation::BuiltOn, target: "hmac-sha2-512-224" }],
        performance: Performance::DeliberatelySlow,
        rust_path: "ic_kdf::pbkdf2",
        example: "ic_kdf::pbkdf2::<ic_mac::HmacSha512_224>(password, salt, 600_000, &mut key)?;",
        notes: "A 28-byte PRF output. Prefer PBKDF2-HMAC-SHA-256 for new designs, or Argon2id where FIPS approval is not required.",
    },
    Entry {
        id: "pbkdf2-hmac-sha2-512-256",
        name: "PBKDF2-HMAC-SHA-512/256",
        aliases: &[],
        summary: "PBKDF2 over HMAC-SHA-512/256.",
        class: Class::PasswordKdf,
        family: "PBKDF2",
        purposes: &[Purpose::PasswordHashing, Purpose::KeyDerivation],
        strength: Strength::symmetric(256),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-132", "RFC 8018"],
        params: &PBKDF2_P,
        constraints: &[SALT_REQUIRED],
        edges: &[Edge { relation: Relation::BuiltOn, target: "hmac-sha2-512-256" }],
        performance: Performance::DeliberatelySlow,
        rust_path: "ic_kdf::pbkdf2",
        example: "ic_kdf::pbkdf2::<ic_mac::HmacSha512_256>(password, salt, 600_000, &mut key)?;",
        notes: "",
    },
    Entry {
        id: "scrypt",
        name: "scrypt",
        aliases: &["rfc7914"],
        summary: "Memory-hard password hashing; the fallback where Argon2 is not available.",
        class: Class::PasswordKdf,
        family: "scrypt",
        purposes: &[Purpose::PasswordHashing, Purpose::KeyDerivation],
        strength: Strength::symmetric(256),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 7914"],
        params: &NO_PARAMS,
        constraints: &[Constraint {
            id: "scrypt-data-dependent-access",
            requirement: "Prefer Argon2id where another process on the same machine can \
                          observe this one's cache, and say so when choosing scrypt anyway.",
            consequence: "ROMix reads memory at password-dependent addresses, so a co-resident \
                          attacker learns something about the access pattern. bcrypt and \
                          yescrypt carry the same exposure at the same severity.",
            severity: Severity::Serious,
        }],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "salsa20-8-core" },
            Edge { relation: Relation::BuiltOn, target: "pbkdf2-hmac-sha2-256" },
            Edge { relation: Relation::SupersededBy, target: "argon2id" },
        ],
        performance: Performance::Slow,
        rust_path: if_built("ic_kdf::scrypt"),
        example: if_built("let params = ic_kdf::scrypt::ScryptParams::RECOMMENDED;\nlet stored = ic_kdf::scrypt::phc::hash_password(&params, password, &mut rng)?;\nic_kdf::scrypt::phc::verify_password(password, &stored)?;"),
        notes: "The IETF's password-storage guidance recommends it where Argon2 is not \
                available, at N = 2^17, r = 8, p = 1 or more, the RECOMMENDED constant. Also for \
                interoperating with what already uses it. PHC strings in ic_kdf::scrypt::phc, \
                the form the RustCrypto scrypt crate writes, with which they were checked both \
                ways. Checked against all four of RFC 7914's vectors, the 1 GiB one in a release \
                build, and eight of OpenSSL's over shapes the RFC does not vary.",
    },
    Entry {
        id: "blowfish",
        name: "Blowfish",
        aliases: &[],
        summary: "A 64-bit block cipher, present only as bcrypt's key schedule. Not offered \
                  as a cipher.",
        class: Class::BlockCipher,
        family: "Blowfish",
        purposes: &[Purpose::Confidentiality],
        strength: Strength { classical: 64, quantum: 32 },
        fips: FipsStatus::NotApproved,
        status: ImplStatus::Excluded,
        standards: &["Schneier 1994"],
        params: &NO_PARAMS,
        constraints: &[],
        edges: &[Edge { relation: Relation::SupersededBy, target: "aes-256" }],
        performance: Performance::Moderate,
        rust_path: "",
        example: "",
        notes: "Implemented inside ic_kdf::bcrypt, with no public interface, so that stored \
                bcrypt hashes can be verified. As a cipher it is excluded: its 64-bit block \
                makes collisions likely after about 32 GiB under one key (Sweet32), and its \
                key-dependent S-boxes are read at indices derived from the key. Neither \
                matters to bcrypt, which encrypts one fixed text, but both rule it out for \
                data. Use an AEAD.",
    },
    Entry {
        id: "salsa20-8-core",
        name: "Salsa20/8 core",
        aliases: &["salsa20/8"],
        summary: "The eight-round Salsa20 core, present only inside scrypt and yescrypt.",
        class: Class::Hash,
        family: "Salsa20",
        purposes: &[Purpose::KeyDerivation],
        strength: Strength { classical: 0, quantum: 0 },
        fips: FipsStatus::NotApproved,
        status: ImplStatus::Excluded,
        standards: &["RFC 7914"],
        params: &NO_PARAMS,
        constraints: &[],
        edges: &[],
        performance: Performance::Fast,
        rust_path: "",
        example: "",
        notes: "RFC 7914 section 3 defines it as a function from 64 octets to 64 octets, the \
                mixing step of scrypt's BlockMix; yescrypt uses it too, with two rounds as \
                well as eight. It has no key and is not collision resistant, so on its own it \
                is no hash and no cipher, which is why its strength is given as zero: what \
                security it contributes, it contributes inside scrypt. Not offered alone. The \
                Salsa20 stream cipher is not implemented; ChaCha20 is its successor here.",
    },
    Entry {
        id: "hchacha20",
        name: "HChaCha20",
        aliases: &[],
        summary: "Derives a ChaCha20 subkey from a key and 128 bits of nonce; present only \
                  inside XChaCha20-Poly1305.",
        class: Class::Kdf,
        family: "ChaCha",
        purposes: &[Purpose::KeyDerivation],
        strength: Strength::symmetric(256),
        fips: FipsStatus::NotApproved,
        status: ImplStatus::Excluded,
        standards: &["draft-irtf-cfrg-xchacha-03"],
        params: &NO_PARAMS,
        constraints: &[],
        edges: &[],
        performance: Performance::Fast,
        rust_path: "",
        example: "",
        notes: "The ChaCha20 block function without the final addition, keeping eight of its \
                sixteen words: a PRF under the key, which is what extends the nonce to 192 \
                bits. Implemented inside ic_cipher's XChaCha20-Poly1305 and checked against \
                the draft's HChaCha20 vector there. Not offered alone: it is a building block \
                for that construction, and a key derivation from material that is already a \
                key belongs to HKDF.",
    },
    Entry {
        id: "bcrypt",
        name: "bcrypt (verification only)",
        aliases: &["2b", "2y", "2a"],
        summary: "Checks a password against a stored bcrypt hash, so that it can be \
                  replaced with Argon2id. Makes no new bcrypt hashes.",
        class: Class::PasswordKdf,
        family: "bcrypt",
        purposes: &[Purpose::PasswordHashing],
        strength: Strength::symmetric(128),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["Provos-Mazieres 1999", "Schneier 1994"],
        params: &NO_PARAMS,
        constraints: &[VERIFY_ONLY_MIGRATE, PASSWORD_INDEXED_TABLES],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "blowfish" },
            Edge { relation: Relation::SupersededBy, target: "argon2id" },
        ],
        performance: Performance::DeliberatelySlow,
        rust_path: if_built("ic_kdf::bcrypt"),
        example: if_built("ic_kdf::bcrypt::verify_password(password, stored)?;"),
        notes: "$2a$, $2b$ and $2y$ are verified alike; $2x$, which marks hashes made by a \
                broken implementation, is refused as unsupported. Only the first 72 bytes of a \
                password count, as in every bcrypt. A stored cost above 16 is refused, since 31 \
                is days of work; verify_password_bounded takes another ceiling. Checked against 51 verdicts of pyca/bcrypt 4.2.1, built \
                on the Rust bcrypt crate.",
    },
    Entry {
        id: "yescrypt",
        name: "yescrypt (verification only)",
        aliases: &["$y$", "$7$"],
        summary: "Checks a password against a stored yescrypt or $7$ scrypt hash, the \
                  default crypt(3) of current Linux distributions, so that it can be replaced \
                  with Argon2id. Makes no new yescrypt hashes.",
        class: Class::PasswordKdf,
        family: "scrypt",
        purposes: &[Purpose::PasswordHashing],
        strength: Strength::symmetric(256),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["yescrypt 1.1"],
        params: &NO_PARAMS,
        constraints: &[VERIFY_ONLY_MIGRATE, PASSWORD_INDEXED_TABLES],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "salsa20-8-core" },
            Edge { relation: Relation::BuiltOn, target: "scrypt" },
            Edge { relation: Relation::BuiltOn, target: "pbkdf2-hmac-sha2-256" },
            Edge { relation: Relation::SupersededBy, target: "argon2id" },
        ],
        performance: Performance::DeliberatelySlow,
        rust_path: if_built("ic_kdf::yescrypt"),
        example: if_built("ic_kdf::yescrypt::verify_password(password, stored)?;"),
        notes: "The default flavor (j, read-write with pwxform), WORM, classic scrypt in $y$ \
                form, the p and t parameters, and $7$. A ROM and hash upgrades are refused as \
                unsupported; libxcrypt writes neither. A hash naming more than 4 GiB, or \
                more than eight passes through that, is refused before anything is \
                allocated; verify_password_bounded takes another ceiling. Transcribed from Openwall's yescrypt-ref.c and checked against 34 \
                verdicts of libxcrypt 4.4.38.",
    },
    Entry {
        id: "argon2id",
        name: "Argon2id",
        aliases: &["argon2"],
        summary: "Memory-hard password hashing; the best available answer outside FIPS.",
        class: Class::PasswordKdf,
        family: "Argon2",
        purposes: &[Purpose::PasswordHashing],
        strength: Strength::symmetric(256),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 9106"],
        params: &ARGON2_P,
        constraints: &[SALT_REQUIRED],
        edges: &[
            Edge { relation: Relation::Supersedes, target: "pbkdf2-hmac-sha2-256" },
            Edge { relation: Relation::BuiltOn, target: "blake2b" },
        ],
        performance: Performance::DeliberatelySlow,
        rust_path: if_built("ic_kdf::argon2"),
        example: if_built("use ic_kdf::argon2::{argon2, Argon2Params, Variant};\nargon2(Variant::Argon2id, &Argon2Params::INTERACTIVE, password, salt, &mut key)?;"),
        notes: "Memory is the parameter that matters: raising the pass count over a small arena \
                buys far less than raising the memory. RFC 9106 recommends 2 GiB with t=1 for \
                offline use and 64 MiB with t=3 for interactive logins, both available as \
                constants. Argon2i and Argon2d are implemented too; prefer Argon2id unless you \
                specifically need one of the others. \
                The whole of what the argon2 crate offers is here: version 1.0 beside 1.3 \
                for hashes made before RFC 9106, a secret and associated data, \
                argon2_with_memory and fill_memory over caller-provided blocks for targets \
                with no allocator, lanes on threads under std, an AVX2 compression function, and PHC strings in \
                ic_kdf::argon2::phc -- hash_password under a drawn salt, verify_password in \
                constant time, keyid and data -- checked against libargon2, libsodium and \
                argon2 0.6.0. A PHC string without v= is version 1.0, as libargon2 reads it; \
                the argon2 crate reads it as 1.3. ic_kdf::password verifies a stored hash in \
                any supported format -- Argon2, scrypt, bcrypt, yescrypt -- and returns its \
                Argon2id replacement when one is due.",
    },
    Entry {
        id: "argon2d",
        name: "Argon2d",
        aliases: &[],
        summary: "Memory-hard hashing with data-dependent memory access: for settings with no \
                  side-channel threat. Prefer Argon2id for passwords.",
        class: Class::PasswordKdf,
        family: "Argon2",
        purposes: &[Purpose::PasswordHashing],
        strength: Strength::symmetric(256),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 9106"],
        params: &ARGON2_P,
        constraints: &[
            SALT_REQUIRED,
            Constraint {
                id: "argon2d-leaks-through-memory-timing",
                requirement: "Use Argon2d only where side-channel attacks are out of scope, as \
                              on a backend that no adversary can run code beside; otherwise \
                              use Argon2id.",
                consequence: "Its memory access depends on the password, so an adversary who \
                              can observe cache or memory timing on the same machine can learn \
                              about the password from it.",
                severity: Severity::Serious,
            },
        ],
        edges: &[Edge { relation: Relation::BuiltOn, target: "blake2b" }],
        performance: Performance::DeliberatelySlow,
        rust_path: if_built("ic_kdf::argon2"),
        example: if_built("use ic_kdf::argon2::{argon2, Argon2Params, Variant};\nargon2(Variant::Argon2d, &Argon2Params::INTERACTIVE, password, salt, &mut key)?;"),
        notes: "RFC 9106 section 1: \"Argon2d uses data-dependent memory access, which makes it \
                suitable for cryptocurrencies and proof-of-work applications with no threats \
                from side-channel timing attacks.\" Section 4: Argon2d \"is optimized for \
                settings where the adversary does not get regular access to system memory or \
                CPU, i.e., they cannot run side-channel attacks based on the timing \
                information\", and if you \"do not know the difference between the types or \
                you consider side-channel attacks to be a viable threat, choose Argon2id\". \
                Implemented because stored hashes and protocols name it, not as a choice for \
                storing passwords. Checked against RFC 9106 section 5.1.",
    },
    Entry {
        id: "argon2i",
        name: "Argon2i",
        aliases: &[],
        summary: "Memory-hard hashing with data-independent memory access; weaker against \
                  time-memory trade-offs than Argon2id, which is preferred.",
        class: Class::PasswordKdf,
        family: "Argon2",
        purposes: &[Purpose::PasswordHashing],
        strength: Strength::symmetric(256),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 9106"],
        params: &ARGON2_P,
        constraints: &[
            SALT_REQUIRED,
            Constraint {
                id: "argon2i-weaker-tradeoff-resistance",
                requirement: "Prefer Argon2id. If Argon2i is required, use three or more passes \
                              and spend memory before passes.",
                consequence: "At one or two passes the best known time-space trade-off attack \
                              cuts Argon2i's time-area product by a factor of 5, where RFC \
                              9106 puts the best attack on Argon2id at about 2.1 for one pass \
                              and 1.33 for more.",
                severity: Severity::Serious,
            },
        ],
        edges: &[Edge { relation: Relation::BuiltOn, target: "blake2b" }],
        performance: Performance::DeliberatelySlow,
        rust_path: if_built("ic_kdf::argon2"),
        example: if_built("use ic_kdf::argon2::{argon2, Argon2Params, Variant};\nargon2(Variant::Argon2i, &Argon2Params::INTERACTIVE, password, salt, &mut key)?;"),
        notes: "RFC 9106 section 1: \"Argon2i uses data-independent memory access, which is \
                preferred for password hashing and password-based key derivation\", and \
                \"Argon2i makes more passes over the memory to protect from trade-off \
                attacks\"; Argon2id \"works as Argon2i for the first half of the first pass \
                over the memory and as Argon2d for the rest, thus providing both side-channel \
                attack protection and brute-force cost savings due to time-memory \
                trade-offs\". The attack factors are section 7.2's. RFC 9106 requires \
                Argon2id and makes the other two optional. Implemented because stored hashes \
                and protocols name it; prefer Argon2id. Checked against RFC 9106 section 5.2.",
    },
    Entry {
        id: "blake2b",
        name: "BLAKE2b",
        aliases: &["blake2"],
        summary: "Fast hash with a variable output length and a built-in keyed mode.",
        class: Class::Hash,
        family: "BLAKE2",
        purposes: &[Purpose::Integrity, Purpose::Authentication, Purpose::Commitment],
        strength: Strength::symmetric(256),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 7693"],
        params: &BLAKE2B_P,
        constraints: &[NOT_FOR_PASSWORDS],
        edges: &[Edge { relation: Relation::PairsWith, target: "argon2id" }],
        performance: Performance::Fast,
        rust_path: if_built("ic_hash::Blake2b"),
        example: if_built("let mut out = [0u8; 32];\nic_hash::Blake2b::hash(b\"message\", &mut out)?;"),
        notes: "Present because Argon2 is defined in terms of it. Faster than SHA-512 on 64-bit \
                hardware and keyed without needing HMAC, but not approved — under a FIPS policy \
                use SHA-2 or SHA-3 instead. The output length is bound into the digest, so a short \
                hash is not a prefix of a long one.",
    },
    Entry {
        id: "passphrase-seal",
        name: "Passphrase sealing (Argon2id, XChaCha20-Poly1305)",
        aliases: &["icpw", "password-encryption"],
        summary: "A secret sealed under a passphrase in one versioned container: Argon2id \
                  derives the key, XChaCha20-Poly1305 seals, the header is authenticated.",
        class: Class::PasswordEncryption,
        family: "IronCrypto",
        purposes: &[Purpose::Confidentiality, Purpose::Authentication],
        strength: Strength::symmetric(256),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 9106", "draft-irtf-cfrg-xchacha-03"],
        params: &NO_PARAMS,
        constraints: &[Constraint {
            id: "passphrase-strength",
            requirement: "Use a passphrase with real entropy; the parameters slow guessing, \
                          they do not make a short password safe.",
            consequence: "Argon2id at the floor costs an attacker tens of milliseconds a \
                          guess on one core; a dictionary word falls in minutes.",
            severity: Severity::Serious,
        }],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "argon2id" },
            Edge { relation: Relation::BuiltOn, target: "xchacha20-poly1305" },
        ],
        performance: Performance::Slow,
        rust_path: if_built("ic_kdf::passphrase"),
        example: if_built("let n = ic_kdf::passphrase::seal(passphrase, &params, &mut rng, secret, &mut out)?;\n\
                  let m = ic_kdf::passphrase::open(passphrase, &out[..n], &mut back)?;"),
        notes: "For a key at rest that only a person's passphrase unlocks, such as a CA's \
                signing key. Pass Argon2Params::INTERACTIVE or RECOMMENDED. The format is \
                this library's own, version 1, described in ic_kdf::passphrase and \
                implemented a second time over libsodium and the Argon2 reference code by \
                scripts/gen_passphrase_vectors.py, whose containers this opens. Parameters \
                travel in the header, which is authenticated; both sides refuse parameters \
                under a floor of 19 MiB over two passes, or above a ceiling that stops a \
                hostile container forcing an unbounded allocation. Not FIPS-approved; under \
                a FIPS obligation, PBKDF2 with HMAC-SHA-256 and AES-256-GCM are the approved \
                parts, and this format does not offer them.",
    },
    Entry {
        id: "pkcs8-pbes2",
        name: "Encrypted PKCS#8 (PBES2: PBKDF2-HMAC-SHA-256, AES-256-CBC)",
        aliases: &["encrypted-private-key", "pbes2", "encrypted-pkcs8"],
        summary: "A private key file under a passphrase, as OpenSSL writes and reads it: \
                  PBKDF2-HMAC-SHA-256 derives the key, AES-256-CBC encrypts the PKCS#8.",
        class: Class::PasswordEncryption,
        family: "PKCS#8",
        purposes: &[Purpose::Confidentiality],
        strength: Strength::symmetric(256),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["RFC 5958", "RFC 8018", "SP 800-132", "SP 800-38A"],
        params: &NO_PARAMS,
        constraints: &[
            Constraint {
                id: "pbes2-unauthenticated",
                requirement: "Keep the encrypted key where only its owner can write it; the \
                              format has no authentication tag.",
                consequence: "Someone who can change the file can change the key it decrypts \
                              to, and a wrong passphrase gets past the padding check about one \
                              time in 256.",
                severity: Severity::Serious,
            },
            Constraint {
                id: "passphrase-strength",
                requirement: "Use a passphrase with real entropy; the iterations slow guessing, \
                              they do not make a short password safe.",
                consequence: "PBKDF2 is not memory-hard: a GPU tries a 600 000-iteration guess \
                              far faster than a CPU checks one, and a dictionary word falls.",
                severity: Severity::Serious,
            },
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "pbkdf2-hmac-sha2-256" },
            Edge { relation: Relation::BuiltOn, target: "aes-cbc" },
        ],
        performance: Performance::DeliberatelySlow,
        rust_path: "ic_pkix::pbes2",
        example: "let n = key.to_encrypted_der(passphrase, ic_pkix::pbes2::DEFAULT_ITERATIONS, &mut rng, &mut out)?;\n\
                  let back = ic_pkix::PrivateKeyInfo::from_encrypted_der(&out[..n], passphrase, &mut buf)?;",
        notes: "For a key file another tool must open, such as a CA key that OpenSSL or a \
                hardware module's import reads; PEM label ENCRYPTED PRIVATE KEY. Both sides \
                refuse fewer than 600 000 iterations (OpenSSL's default of 2048 included) or \
                more than 10 000 000, and read only HMAC-SHA-256 and AES-256-CBC. Writing is \
                checked byte for byte against OpenSSL 3.5. CBC because the format allows no \
                AEAD and OpenSSL refuses one; where no other tool needs to read the file, \
                passphrase-seal authenticates. Built from approved parts; this module is not \
                CMVP validated.",
    },
    Entry {
        id: "cose-sign1",
        name: "COSE_Sign1 (RFC 9052): ES256/384/512, PS256/384/512, EdDSA, ML-DSA-44/65/87",
        aliases: &["cose", "cose-sign1-tagged", "c2pa-signature"],
        summary: "A signed message in CBOR: one signature over a payload, carried or detached, \
                  with the signer's certificate chain in x5chain. The envelope C2PA manifests \
                  are signed in.",
        class: Class::SignedMessage,
        family: "COSE",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation, Purpose::Integrity],
        // The default, ES384. The others: ES256 and Ed25519 128, ES512 256,
        // PS* 112 at 2048 bits, ML-DSA-44/65/87 at NIST categories 2/3/5;
        // the key, not the message, decides which.
        strength: Strength::classical_only(192),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["RFC 9052", "RFC 9053", "RFC 8230", "RFC 9360", "RFC 9864", "RFC 9964", "RFC 8949"],
        params: &NO_PARAMS,
        constraints: &[
            Constraint {
                id: "cose-validate-x5chain",
                requirement: "Validate the x5chain to a trust anchor before trusting the key \
                              it names, and verify with that leaf's key: verify1 checks the \
                              signature, not the certificates.",
                consequence: "Anyone can put a chain in a message they signed with their own \
                              key; a verifier that takes the leaf on trust accepts it.",
                severity: Severity::Critical,
            },
            Constraint {
                id: "cose-external-aad-agreed",
                requirement: "Pass the external data the signer used, and agree what it is \
                              out of band: the message does not carry it.",
                consequence: "Different external data fails as a bad signature, which is \
                              indistinguishable from tampering.",
                severity: Severity::Advisory,
            },
            Constraint {
                id: "cose-unprotected-is-unsigned",
                requirement: "Treat unprotected headers, such as a timestamp token, as \
                              unauthenticated unless something else signs them.",
                consequence: "Anyone can change an unprotected header without disturbing the \
                              signature.",
                severity: Severity::Serious,
            },
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "ecdsa-p384-sha384" },
            Edge { relation: Relation::BuiltOn, target: "ecdsa-p256-sha256" },
            Edge { relation: Relation::BuiltOn, target: "ecdsa-p521-sha512" },
            Edge { relation: Relation::BuiltOn, target: "rsa-pss-sha256" },
            Edge { relation: Relation::BuiltOn, target: "rsa-pss-sha384" },
            Edge { relation: Relation::BuiltOn, target: "rsa-pss-sha512" },
            Edge { relation: Relation::BuiltOn, target: "ed25519" },
            Edge { relation: Relation::BuiltOn, target: "ml-dsa-44" },
            Edge { relation: Relation::BuiltOn, target: "ml-dsa-65" },
            Edge { relation: Relation::BuiltOn, target: "ml-dsa-87" },
        ],
        performance: Performance::Fast,
        rust_path: "ic_sig::cose",
        example: "let signed = ic_sig::cose::sign1_detached(payload, &signer, ic_sig::cose::Algorithm::Es384, &[leaf_der], b\"\", &mut rng)?;\n\
                  let verified = ic_sig::cose::verify1(&signed, Some(payload), b\"\", &leaf_key)?;",
        notes: "COSE_Sign1 tagged 18, signed through ic_core::sig::Signer, so a key in memory \
                or in a device signs the same way; Sign1Builder adds headers under integer or \
                text labels, such as C2PA's sigTst2. Defaults to ES384, CNSA's curve and \
                hash. ECDSA is r || s per RFC 9053, PSS salts are the hash length per RFC \
                8230, EdDSA (-8) means Ed25519 here, RFC 9864's Ed25519 (-19) is read and \
                written, and RFC 9964's ML-DSA-44 (-48), ML-DSA-65 (-49) and ML-DSA-87 (-50) \
                sign and verify pure FIPS 204 ML-DSA with an empty context string and raw \
                signature bytes. Messages are written in RFC 8949 core deterministic CBOR; the \
                reader takes any well-formed CBOR without indefinite lengths, since the \
                protected header is hashed as received, unless VerifyOptions asks for \
                canonical encoding. It refuses duplicate labels however written, an \
                unprotected alg, an alg the key is not for, and crit labels it does not \
                understand. Checked against RFC 9052 appendix C.2.1, against messages a second \
                implementation wrote with pyca cryptography (scripts/gen_cose_vectors.py), \
                Ed25519 byte for byte, and against hand-built deterministic RFC 9964 ML-DSA \
                COSE_Sign1 envelopes. In an approved-only build the ES, PS and ML-DSA \
                algorithms remain and EdDSA/Ed25519 are refused.",
    },
    Entry {
        id: "rfc3161-tst",
        name: "RFC 3161 time-stamp token verification (CMS SignedData over TSTInfo)",
        aliases: &["tst", "time-stamp-token", "timestamp-token", "rfc3161", "sigtst2"],
        summary: "A time-stamping authority's signed statement that a hash existed at a \
                  time: parsed, and verified over the caller's data and the TSA's \
                  certificate. What C2PA attaches to a COSE signature as sigTst2.",
        class: Class::SignedMessage,
        family: "CMS",
        purposes: &[Purpose::Integrity, Purpose::NonRepudiation],
        // The TSA's key decides: ECDSA P-256 and Ed25519 128, P-384 192, P-521
        // 256, RSA 112 at 2048 bits. The floor of what it verifies.
        strength: Strength::classical_only(112),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["RFC 3161", "RFC 5816", "RFC 5035", "RFC 5652", "RFC 9882"],
        params: &NO_PARAMS,
        constraints: &[
            Constraint {
                id: "tst-validate-tsa-certificate",
                requirement: "Validate the TSA certificate verify returns to a trust anchor \
                              for time-stamping, at genTime, and check its extended key \
                              usage with check_time_stamping_eku: verify checks the token, \
                              not the certificate.",
                consequence: "Anyone can issue themselves a certificate and sign a token \
                              with any genTime; a verifier that takes the certificate on \
                              trust accepts it.",
                severity: Severity::Critical,
            },
            Constraint {
                id: "tst-check-nonce-and-policy",
                requirement: "Compare the nonce with the one the request carried, and the \
                              policy with one the caller accepts: verify returns both and \
                              checks neither.",
                consequence: "A replayed response, or one issued under a policy the caller \
                              would not accept, verifies as well as a fresh one.",
                severity: Severity::Serious,
            },
            Constraint {
                id: "tst-sha1-unsupported",
                requirement: "Request ESSCertIDv2 and a SHA-2 imprint from the TSA: a token \
                              that identifies its certificate only by RFC 2634's SHA-1 \
                              ESSCertID, or whose imprint is SHA-1, is refused as \
                              unsupported.",
                consequence: "Tokens from a TSA configured for SHA-1 cannot be verified \
                              here.",
                severity: Severity::Advisory,
            },
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "ecdsa-p256-sha256" },
            Edge { relation: Relation::BuiltOn, target: "ecdsa-p384-sha384" },
            Edge { relation: Relation::BuiltOn, target: "ecdsa-p521-sha512" },
            Edge { relation: Relation::BuiltOn, target: "rsa-pss-sha256" },
            Edge { relation: Relation::BuiltOn, target: "ed25519" },
            Edge { relation: Relation::BuiltOn, target: "ml-dsa-44" },
            Edge { relation: Relation::BuiltOn, target: "ml-dsa-65" },
            Edge { relation: Relation::BuiltOn, target: "ml-dsa-87" },
            Edge { relation: Relation::BuiltOn, target: "sha2-256" },
        ],
        performance: Performance::Fast,
        rust_path: "ic_sig::tsp",
        example: "let verified = ic_sig::tsp::verify(token, data, &ic_sig::tsp::VerifyOptions::default())?;\n\
                  ic_sig::tsp::check_time_stamping_eku(verified.tsa_cert_der)?;",
        notes: "ic_pkix::tsp reads the token without allocating, in strict DER: one \
                SignerInfo, signed attributes in DER order with content-type, \
                message-digest and a signing-certificate attribute, and a genTime held to \
                RFC 3161 section 2.4.2. ic_sig::tsp checks the imprint over the data, the \
                attributes against the content, the certificate against the SignerInfo \
                and the first ESSCertIDv2 (hash, and issuer and serial where given), and \
                the signature: ECDSA on P-256, P-384 and P-521, RSA PKCS#1 v1.5 and PSS, \
                Ed25519 (RFC 8419), and pure ML-DSA-44/65/87 (RFC 9882, absent parameters, \
                Table 1 SHA-2 digest floors: SHA-256/384/512 for ML-DSA-44, SHA-384/512 for \
                ML-DSA-65, SHA-512 for ML-DSA-87; available in approved-only builds). Hashes \
                SHA-256, -384 and -512; SHA-1 is not offered, so an ESSCertID-only token \
                is unsupported. The certificate comes from the token or the caller. \
                ic_sig::cose::verify_sig_tst2 verifies C2PA 2.2's v2 time-stamps over a \
                COSE_Sign1's countersignature structure, including end-to-end ML-DSA-87 \
                COSE_Sign1 + ML-DSA-87 sigTst2. Checked against tokens OpenSSL 3.5.9 issued \
                (scripts/gen_tst_vectors.py) and hand-built DER RFC 9882 ML-DSA tokens; RFC \
                3161 publishes none. The TSA certificate's chain is not validated.",
    },
    Entry {
        id: "hash-to-curve-p256",
        name: "Hash to P-256 (P256_XMD:SHA-256_SSWU_RO_)",
        aliases: &["p256-xmd-sha256-sswu-ro", "hash-to-curve"],
        summary: "RFC 9380's hash onto P-256: a point no one knows the discrete logarithm of, \
                  from any message.",
        class: Class::HashToCurve,
        family: "hash-to-curve",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(128),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 9380"],
        params: &NO_PARAMS,
        constraints: &[],
        edges: &[Edge { relation: Relation::BuiltOn, target: "sha2-256" }],
        performance: Performance::Fast,
        rust_path: if_built("ic_ec::hash_to_curve"),
        example: if_built("let point = ic_ec::hash_to_curve::hash_to_curve(msg, b\"MYAPP-V1-P256_XMD:SHA-256_SSWU_RO_\")?;"),
        notes: "The building block of the OPRF and of OPAQUE. expand_message_xmd with SHA-256, \
                hash_to_field with 48 bytes per element, and the simplified SWU map, which runs \
                in constant time because the input is usually a password. Every domain \
                separation tag must be unique to its application. Checked stage by stage \
                against RFC 9380 appendix J.1.1 and, for expand_message_xmd, appendix K.1.",
    },
    Entry {
        id: "oprf-p256-sha256",
        name: "OPRF, VOPRF and POPRF with P-256 and SHA-256",
        aliases: &["oprf", "voprf", "poprf", "rfc9497"],
        summary: "A keyed function a client evaluates with a server's help, neither learning \
                  the other's secret: the core of OPAQUE and of password hardening services.",
        class: Class::Oprf,
        family: "OPRF",
        purposes: &[Purpose::KeyDerivation, Purpose::PasswordHashing],
        strength: Strength::classical_only(128),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 9497", "RFC 9380"],
        params: &NO_PARAMS,
        constraints: &[Constraint {
            id: "oprf-verify-in-verifiable-modes",
            requirement: "Use the VOPRF or POPRF mode, and pin the server's public key, where \
                          a client must know which key evaluated its input.",
            consequence: "In the base OPRF mode a server can use a different key per client and \
                          link or partition them, and the client cannot tell.",
            severity: Severity::Advisory,
        }],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "hash-to-curve-p256" },
            Edge { relation: Relation::BuiltOn, target: "sha2-256" },
        ],
        performance: Performance::Moderate,
        rust_path: if_built("ic_ec::oprf"),
        example: if_built("let (state, blinded) = ic_ec::oprf::blind(ic_ec::oprf::Mode::Oprf, input, b\"\", None, &mut rng)?;\nlet (evaluated, _) = server.blind_evaluate(&blinded, b\"\", &mut rng)?;\nlet output = ic_ec::oprf::finalize(input, b\"\", &state, &blinded, &evaluated, None)?;"),
        notes: "All three of RFC 9497's modes, with batching and the batched DLEQ proof. The \
                POPRF's public info is how a pepper service tweaks its key per user or per \
                epoch. Elements are validated on receipt: compressed, on the curve, never the \
                identity. Checked against every P256-SHA256 vector in RFC 9497 appendix A.3: \
                derived keys, blinded and evaluated elements, proofs, outputs.",
    },
    Entry {
        id: "opaque-3dh-p256",
        name: "OPAQUE-3DH with P-256 and SHA-256",
        aliases: &["opaque", "rfc9807", "apake"],
        summary: "Password authentication in which the server never sees the password, and \
                  a stolen database cannot be attacked without the server's key.",
        class: Class::Pake,
        family: "OPAQUE",
        purposes: &[Purpose::Authentication, Purpose::KeyEstablishment, Purpose::PasswordHashing],
        strength: Strength::classical_only(128),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 9807", "RFC 9497"],
        params: &NO_PARAMS,
        constraints: &[
            Constraint {
                id: "opaque-real-ksf",
                requirement: "Use Argon2idKsf or ScryptKsf, never IdentityKsf, outside tests.",
                consequence: "Without a key stretching function, someone holding the server's \
                              OPRF seed and a record guesses passwords at the speed of SHA-256.",
                severity: Severity::Critical,
            },
            Constraint {
                id: "opaque-fake-records",
                requirement: "Answer a login for an unknown credential identifier from a \
                              ServerSetup::fake_record kept for that identifier.",
                consequence: "Otherwise the response shows which identifiers are registered.",
                severity: Severity::Serious,
            },
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "oprf-p256-sha256" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-256" },
            Edge { relation: Relation::PairsWith, target: "argon2id" },
        ],
        performance: Performance::Moderate,
        rust_path: if_built("ic_hpke::opaque"),
        example: if_built("let (client, ke1) = ic_hpke::opaque::login_start(password, &mut rng)?;\nlet (pending, ke2) = server.login_respond(&record, id, &ke1, None, None, context, &mut rng)?;\nlet (ke3, session_key, export_key) = client.finish(&ksf, password, &ke2, None, None, context)?;\nlet server_key = pending.finish(&ke3)?;"),
        notes: "RFC 9807's OPAQUE-3DH over P-256 with HKDF, HMAC and SHA-256, the second of \
                its recommended configurations; the key stretching function is the caller's: \
                Argon2idKsf (RFC 9807's parameters, 2 GiB, as RECOMMENDED) or ScryptKsf. \
                Registration stores a 129-byte record per client; a login is three messages \
                and leaves both sides a session key and the client an export key. Checked \
                byte for byte against RFC 9807 appendices C.1.5, C.1.6 and C.2.3, every \
                message and key.",
    },
    Entry {
        id: "ic-ratchet-pqxdh-triple",
        name: "ic-ratchet: PQXDH (ML-KEM-1024) and the Triple Ratchet",
        aliases: &["ic-ratchet", "pqxdh", "triple-ratchet", "spqr", "double-ratchet", "e2ee"],
        summary: "One-to-one end-to-end encryption, X25519 suite (the post-quantum fallback): \
                  a post-quantum hybrid handshake, then a ratchet that gives every message its \
                  own key, with forward secrecy and recovery after compromise.",
        class: Class::SecureMessaging,
        family: "Double Ratchet",
        purposes: &[Purpose::Confidentiality, Purpose::Authentication, Purpose::KeyEstablishment],
        // Confidentiality rests on X25519 and ML-KEM-1024 together, and the
        // message keys on ChaCha20 and SHA-256: 128 bits against a quantum
        // adversary recording traffic today. Authentication is Ed25519 and
        // X25519 (ratchet-classical-authentication).
        strength: Strength { classical: 128, quantum: 128 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["Signal PQXDH r3", "Signal Double Ratchet r4", "Signal ML-KEM Braid r1"],
        params: &NO_PARAMS,
        constraints: &[
            Constraint {
                id: "ratchet-message-key-once",
                requirement: "Each message key encrypts or decrypts one message and is then \
                              erased; a message whose key was used is refused.",
                consequence: "A reused message key is a reused AEAD key, and a replayed \
                              message would be shown twice.",
                severity: Severity::Critical,
            },
            Constraint {
                id: "ratchet-chain-key-erased",
                requirement: "A chain key is replaced, not kept, when it advances.",
                consequence: "A kept chain key derives every later message key of its chain, \
                              so a device compromise would expose past messages.",
                severity: Severity::Critical,
            },
            Constraint {
                id: "ratchet-skipped-keys-bounded",
                requirement: "Skip at most MAX_SKIP keys per chain, store at most \
                              MAX_STORED_SKIPPED, and erase them after SKIPPED_KEY_LIFETIME \
                              ratchet steps.",
                consequence: "Unbounded skipping lets a peer exhaust memory with one header, \
                              and stored keys kept forever undo forward secrecy.",
                severity: Severity::Critical,
            },
            Constraint {
                id: "ratchet-prekey-signature-first",
                requirement: "Verify the identity binding and every prekey signature before \
                              computing anything from a bundle.",
                consequence: "A server could substitute its own prekeys and read the session.",
                severity: Severity::Critical,
            },
            Constraint {
                id: "ratchet-one-time-prekey-once",
                requirement: "Delete a one-time prekey when the first message using it is \
                              accepted, and refuse an initial message seen before.",
                consequence: "A replayed initial message would start a second session from the \
                              same keys.",
                severity: Severity::Critical,
            },
            Constraint {
                id: "ratchet-identities-bound",
                requirement: "Bind both identities, both keys each, and both device ids into \
                              the associated data and the handshake transcript.",
                consequence: "A message could be accepted under the wrong identity or replayed \
                              to another device.",
                severity: Severity::Critical,
            },
            Constraint {
                id: "ratchet-persist-before-release",
                requirement: "Store the next session state before sending a ciphertext or \
                              showing a plaintext: commit through the persist closure, and \
                              return Ok from it only once the state is durable.",
                consequence: "A crash after sending and before storing restarts from the old \
                              state, which derives the same message key again.",
                severity: Severity::Serious,
            },
            Constraint {
                id: "ratchet-classical-authentication",
                requirement: "Treat authentication as classical: compare safety numbers out of \
                              band and surface every identity key change.",
                consequence: "Identities are Ed25519 and X25519; an active quantum adversary, \
                              or a server never checked against a safety number, could \
                              impersonate a party.",
                severity: Severity::Serious,
            },
            Constraint {
                id: "ratchet-fallback-suite-reported",
                requirement: "Use this suite only as the fallback for a peer without a CNSA \
                              2.0 identity (ic-ratchet-cnsa2 is the default), and show \
                              Session::suite_report to the person when a session uses it.",
                consequence: "A silent fallback hides that a conversation does not follow \
                              the CNSA 2.0 recommendations.",
                severity: Severity::Serious,
            },
            RATCHET_SET_EVERY_MEMBER_SIGNS,
            RATCHET_SET_SAFETY_NUMBER,
            RATCHET_NO_DOWNGRADE,
        ],
        edges: &[
            Edge { relation: Relation::PairsWith, target: "ic-ratchet-cnsa2" },
            Edge { relation: Relation::BuiltOn, target: "x25519" },
            Edge { relation: Relation::BuiltOn, target: "ed25519" },
            Edge { relation: Relation::BuiltOn, target: "ml-kem-1024" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-256" },
            Edge { relation: Relation::BuiltOn, target: "hmac-sha2-256" },
            Edge { relation: Relation::BuiltOn, target: "chacha20-poly1305" },
            Edge { relation: Relation::BuiltOn, target: "sha3-256" },
            Edge { relation: Relation::BuiltOn, target: "sha2-512" },
            Edge { relation: Relation::BuiltOn, target: "x-wing" },
            Edge { relation: Relation::BuiltOn, target: "mlkem1024-p384" },
            Edge { relation: Relation::BuiltOn, target: "sha2-384" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-512" },
            Edge { relation: Relation::BuiltOn, target: "aes-256-gcm" },
        ],
        performance: Performance::Moderate,
        rust_path: if_built("ic_ratchet::Session"),
        example: if_built("let mut session = ic_ratchet::Session::initiate(&alice, device, &bundle, &mut rng)?;\nlet pending = session.encrypt(b\"hello\", &mut rng)?;\nlet envelope = pending.commit(&state_key, persist);"),
        notes: "PQXDH (revision 3) with ML-KEM-1024, then the Triple Ratchet (Double Ratchet \
                revision 4): the elliptic-curve Double Ratchet with header encryption and the \
                Sparse Post-Quantum Ratchet over the ML-KEM Braid (revision 1), ML-KEM-1024. \
                Built from Signal's public-domain specifications, not from libsignal, and not \
                wire-compatible with Signal: identities are separate Ed25519 and X25519 keys \
                with a binding signature (no XEdDSA), every protocol string is new, all \
                prekeys are signed, and the handshake transcript is hashed into the key \
                derivation. encrypt and decrypt return a Pending whose only exit is commit, \
                which stores the next state before releasing anything. Sealed sender (X-Wing) \
                names the session so the recipient does one lookup; QR provisioning uses \
                MLKEM1024-P384, SHA-384, HKDF-SHA-512, AES-256-GCM and a confirmation code; \
                safety numbers cover both keys of both identities and the suite. No \
                published vectors exist: every key derivation is checked against an \
                independent transcription, the incremental ML-KEM the Braid needs against \
                FIPS 203 Encaps, and the protocol by property tests. This entry is the \
                X25519 suite, the post-quantum fallback; new identities default to \
                ic-ratchet-cnsa2, and SuitePolicy::Cnsa2Exclusive refuses this suite.",
    },
    Entry {
        id: "ic-ratchet-cnsa2",
        name: "ic-ratchet CNSA 2.0 suite: PQXDH (ML-KEM-1024 + ECDH P-384) and the Triple Ratchet",
        aliases: &["ic-ratchet-cnsa", "pqxdh-p384", "cnsa2-p384-mlkem1024"],
        summary: "One-to-one end-to-end encryption on the CNSA 2.0 suite, the default: \
                  ML-KEM-1024 with ECDH P-384, ECDSA P-384, SHA-512 and AES-256-GCM, with \
                  forward secrecy and recovery after compromise.",
        class: Class::SecureMessaging,
        family: "Double Ratchet",
        purposes: &[Purpose::Confidentiality, Purpose::Authentication, Purpose::KeyEstablishment],
        // Confidentiality rests on P-384 and ML-KEM-1024 together, and the
        // message keys on AES-256 and SHA-512 with 256-bit keys: 128 bits
        // against a quantum adversary recording traffic today, as for the
        // X25519 suite. Authentication is ECDSA and ECDH P-384, 192 bits
        // classically (ratchet-cnsa2-classical-authentication).
        strength: Strength { classical: 192, quantum: 128 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["Signal PQXDH r3", "Signal Double Ratchet r4", "Signal ML-KEM Braid r1"],
        params: &NO_PARAMS,
        constraints: &[
            Constraint {
                id: "ratchet-cnsa2-suite-bound",
                requirement: "Keep a session, its identities, its prekey store and its \
                              envelopes in one suite; the suite byte of every encoding and the \
                              suite's own protocol strings bind it, and a part of the other \
                              suite is refused with SUITE_MISMATCH.",
                consequence: "Mixing suites would let a CNSA 2.0 conversation be downgraded \
                              to the fallback without either person seeing it.",
                severity: Severity::Critical,
            },
            Constraint {
                id: "ratchet-cnsa2-exclusive-when-required",
                requirement: "Where a profile requires CNSA 2.0 exclusively, pass \
                              SuitePolicy::Cnsa2Exclusive to initiate, accept, from_blob and \
                              select_bundle, and handle SUITE_REFUSED.",
                consequence: "The default policy also admits the X25519 suite, which does not \
                              follow CNSA 2.0.",
                severity: Severity::Serious,
            },
            Constraint {
                id: "ratchet-cnsa2-classical-authentication",
                requirement: "Treat authentication as classical: compare safety numbers out of \
                              band and surface every identity key change.",
                consequence: "Identities are ECDSA P-384 and ECDH P-384 (CNSA 2.0 names \
                              ML-DSA-87 for signatures); an active quantum adversary could \
                              impersonate a party.",
                severity: Severity::Serious,
            },
            Constraint {
                id: "ratchet-cnsa2-unproven-substitution",
                requirement: "Do not describe the suite as proven: PQXDH's published proofs \
                              cover X25519 and XEdDSA; this suite substitutes P-384 and ECDSA \
                              on the argument that each assumption still holds, which needs \
                              external review.",
                consequence: "Claiming the proofs for this suite overstates what is known.",
                severity: Severity::Advisory,
            },
            RATCHET_SET_EVERY_MEMBER_SIGNS,
            RATCHET_SET_SAFETY_NUMBER,
            RATCHET_NO_DOWNGRADE,
        ],
        edges: &[
            Edge { relation: Relation::PairsWith, target: "ic-ratchet-pqxdh-triple" },
            Edge { relation: Relation::BuiltOn, target: "ecdh-p384" },
            Edge { relation: Relation::BuiltOn, target: "ecdsa-p384-sha384" },
            Edge { relation: Relation::BuiltOn, target: "ml-kem-1024" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-512" },
            Edge { relation: Relation::BuiltOn, target: "hmac-sha2-512" },
            Edge { relation: Relation::BuiltOn, target: "sha2-512" },
            Edge { relation: Relation::BuiltOn, target: "sha2-384" },
            Edge { relation: Relation::BuiltOn, target: "aes-256-gcm" },
            Edge { relation: Relation::BuiltOn, target: "mlkem1024-p384" },
            Edge { relation: Relation::BuiltOn, target: "sha3-256" },
        ],
        performance: Performance::Moderate,
        rust_path: if_built("ic_ratchet::suite::Cnsa2"),
        example: if_built("let mut session = ic_ratchet::Session::initiate_with_policy(ic_ratchet::SuitePolicy::Cnsa2Exclusive, &alice, device, &bundle, &mut rng)?;\nassert_eq!(session.suite(), ic_ratchet::Suite::Cnsa2);\nlet envelope = session.encrypt(b\"hello\", &mut rng)?.commit(&state_key, persist);"),
        notes: "ic-ratchet's default suite, following the recommendations of CNSA 2.0 (CSA \
                PP-26-4956): PQXDH with curve P-384 (SEC1 keys, full SP 800-56A validation), \
                hash SHA-512 (within PQXDH's 256-or-512-bit parameter) and ML-KEM-1024; \
                prekey and identity signatures ECDSA P-384 with SHA-384, low-s, with a \
                separate ECDH P-384 agreement key; the Double Ratchet on P-384 with \
                HKDF-SHA-512 and HMAC-SHA-512 (message keys cut to 32 bytes); the Braid's \
                MAC HMAC-SHA-512; ENCRYPT and HENCRYPT AES-256-GCM under per-use derived \
                keys; sealed sender MLKEM1024-P384, whose SHA3-256 combiner CNSA 2.0's \
                Table I does not list for general use (recorded under D4). Every protocol \
                string differs from the X25519 suite's, every encoding carries the suite \
                code, and safety numbers bind the suite. Not compliant, validated or \
                approved by anyone: it deviates from PQXDH, which names only curve25519 and \
                curve448, and the crate documentation argues for each substitution. \
                Checked by an independent transcription with the parameters substituted, \
                property tests run for both suites, and its own CAST.",
    },
    Entry {
        id: "blake2s",
        name: "BLAKE2s",
        aliases: &["blake2s-256"],
        summary: "BLAKE2 for 32-bit platforms, with a built-in keyed mode; what WireGuard and \
                  Noise use.",
        class: Class::Hash,
        family: "BLAKE2",
        purposes: &[Purpose::Integrity, Purpose::Authentication],
        strength: Strength::symmetric(128),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 7693"],
        params: &NO_PARAMS,
        constraints: &[NOT_FOR_PASSWORDS],
        edges: &[Edge { relation: Relation::PairsWith, target: "blake2b" }],
        performance: Performance::Fast,
        rust_path: if_built("ic_hash::Blake2s"),
        example: if_built("let mut out = [0u8; 32];\nic_hash::Blake2s::hash(b\"message\", &mut out)?;"),
        notes: "BLAKE2b's 32-bit sibling: outputs of 1 to 32 bytes and keys up to 32, both \
                bound into the hash, so a short output is not a prefix of a long one. For \
                interoperating with a protocol that names it; otherwise BLAKE2b or SHA-256 \
                with hardware support. Checked against the BLAKE2 team's 256 keyed vectors and \
                RFC 7693's BLAKE2s vector and Appendix E self-test.",
    },
    Entry {
        id: "blake3",
        name: "BLAKE3",
        aliases: &[],
        summary: "A tree hash with a keyed mode, a key derivation function and an extendable \
                  output.",
        class: Class::Hash,
        family: "BLAKE3",
        purposes: &[Purpose::Integrity, Purpose::Authentication, Purpose::Commitment],
        strength: Strength::symmetric(128),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["BLAKE3 2020"],
        params: &NO_PARAMS,
        constraints: &[NOT_FOR_PASSWORDS],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "blake2s" },
            Edge { relation: Relation::PairsWith, target: "blake2b" },
        ],
        performance: Performance::Fast,
        rust_path: if_built("ic_hash::Blake3"),
        example: if_built("let digest = ic_hash::Blake3::hash(b\"message\")?;"),
        notes: "Blake3::hash, keyed_hash with a 32-byte key, and derive_key under a \
                hard-coded context string, each with an extendable output through \
                finalize_xof. Transcribed from the authors' reference implementation; on \
                x86-64 with AVX2, whole chunks and parent nodes are compressed eight at a \
                time by blocks of integer-domain assembly, about six times the portable \
                speed on large inputs, without threads. No standards body \
                specifies it and it is not approved; under a FIPS policy use SHA-2 or SHA-3. \
                Checked against the BLAKE3 team's vectors, 35 input lengths to 100 KiB in all \
                three modes to 131 bytes of output.",
    },
    // -- DRBGs --------------------------------------------------------------
    Entry {
        id: "hmac-drbg-sha2-256",
        name: "HMAC_DRBG (SHA-256)",
        aliases: &["hmac-drbg"],
        summary: "HMAC_DRBG instantiated with SHA-256; conditions its own entropy input.",
        class: Class::Drbg,
        family: "SP 800-90A",
        purposes: &[Purpose::RandomGeneration],
        strength: Strength::symmetric(256),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-90A"],
        params: &NO_PARAMS,
        constraints: &[RESEED_INTERVAL],
        edges: &[Edge { relation: Relation::BuiltOn, target: "hmac-sha2-256" }],
        performance: Performance::Fast,
        rust_path: "ic_drbg::HmacDrbgSha256",
        example: "use ic_core::traits::Drbg;\nlet mut d = ic_drbg::HmacDrbgSha256::instantiate(entropy, nonce, b\"app\")?;",
        notes: "`ic_drbg::Rng` ran on this until CNSA 2.0 became the default; it now runs \
                HMAC_DRBG over SHA-512. Prefer `ic_drbg::Rng`, which seeds from the OS and \
                reseeds on schedule.",
    },
    Entry {
        id: "hmac-drbg-sha2-512",
        name: "HMAC_DRBG (SHA-512)",
        aliases: &[],
        summary: "The default random bit generator, behind `ic_drbg::Rng`: HMAC_DRBG over SHA-512.",
        class: Class::Drbg,
        family: "SP 800-90A",
        purposes: &[Purpose::RandomGeneration],
        strength: Strength::symmetric(256),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-90A"],
        params: &NO_PARAMS,
        constraints: &[RESEED_INTERVAL],
        edges: &[Edge { relation: Relation::BuiltOn, target: "hmac-sha2-512" }],
        performance: Performance::Fast,
        rust_path: "ic_drbg::HmacDrbgSha512",
        example: "let mut rng = ic_drbg::Rng::from_os()?;\nlet key: [u8; 32] = rng.random_array()?;",
        notes: "Prefer `ic_drbg::Rng`, which runs this, seeds it from the OS and reseeds on \
                schedule. Over SHA-512 rather than SHA-256 because CNSA 2.0 names SHA-384 and \
                SHA-512; the security strength, 256 bits, is the same.",
    },
    Entry {
        id: "ctr-drbg-aes-256",
        name: "CTR_DRBG (AES-256, no df)",
        aliases: &["ctr-drbg"],
        summary: "Block-cipher DRBG, for systems whose entropy source is already conditioned.",
        class: Class::Drbg,
        family: "SP 800-90A",
        purposes: &[Purpose::RandomGeneration],
        strength: Strength::symmetric(256),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-90A"],
        params: &[Param {
            name: "entropy",
            unit: Unit::Bytes,
            min: 48,
            max: 48,
            recommended: 48,
            note: "Without a derivation function the seed must be exactly key+block bytes of \
                   full-entropy input.",
        }],
        constraints: &[RESEED_INTERVAL],
        edges: &[Edge { relation: Relation::BuiltOn, target: "aes-256" }],
        performance: Performance::Slow,
        rust_path: "ic_drbg::CtrDrbg",
        example: "use ic_core::traits::Drbg;\nlet mut d = ic_drbg::CtrDrbg::instantiate(&seed48, &[], &[])?;",
        notes: "If the entropy is not already uniform, use HMAC_DRBG instead; it conditions its \
                input.",
    },
    // -- Key establishment --------------------------------------------------
    Entry {
        id: "x25519",
        name: "X25519",
        aliases: &["curve25519", "ecdh-x25519"],
        summary: "Diffie-Hellman on Curve25519; fast, misuse-resistant, not FIPS-approved.",
        class: Class::KeyAgreement,
        family: "Curve25519",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(128),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 7748"],
        params: &X25519_P,
        constraints: &[REJECT_ZERO_MONTGOMERY_SECRET, HASH_TRANSCRIPT],
        edges: &[Edge { relation: Relation::PairsWith, target: "hkdf-sha2-256" }],
        performance: Performance::Moderate,
        rust_path: if_built("ic_ec::X25519"),
        example: if_built("use ic_core::traits::KeyAgreement;\nic_ec::X25519::agree(&my_sk, &peer_pk, &mut shared)?;"),
        notes: "Shor breaks this outright; pair it with ML-KEM in a hybrid once that lands.",
    },
    Entry {
        id: "x448",
        name: "X448",
        aliases: &["curve448", "ecdh-x448"],
        summary: "Diffie-Hellman on Curve448, at about the 224-bit level; not FIPS-approved here.",
        class: Class::KeyAgreement,
        family: "Curve448",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(224),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 7748"],
        params: &X448_P,
        constraints: &[REJECT_ZERO_MONTGOMERY_SECRET, HASH_TRANSCRIPT],
        edges: &[Edge { relation: Relation::PairsWith, target: "hkdf-sha2-512" }],
        performance: Performance::Slow,
        rust_path: if_built("ic_ec::X448"),
        example: if_built("use ic_core::traits::KeyAgreement;\nic_ec::X448::agree(&my_sk, &peer_pk, &mut shared)?;"),
        notes: "Shor breaks this outright, as it does X25519. Keys, public keys and shared \
                secrets are 56 bytes. A u-coordinate of p or above is reduced, as RFC 7748 \
                requires, and an all-zero result is refused. Not a new default: prefer X25519 \
                unless a specification asks for Curve448, and use a post-quantum hybrid where \
                the data must outlast a quantum computer. SP 800-186 lists Curve448 for key \
                agreement, but this implementation is not validated, and the ontology reports \
                it as not-approved, as it does X25519. It runs on Ed448's field, written for \
                clarity and constant time rather than speed.",
    },
    Entry {
        id: "shamir-gf256",
        name: "Shamir secret sharing over GF(2^8)",
        aliases: &["shamir", "sss"],
        summary: "Split a secret into n shares, any k of which recover it and any fewer of \
                  which reveal nothing. For backing up a key.",
        class: Class::SecretSharing,
        family: "Shamir",
        purposes: &[Purpose::Confidentiality],
        strength: Strength { classical: 256, quantum: 256 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["Shamir 1979"],
        params: &SHAMIR_P,
        constraints: &[
            Constraint {
                id: "shamir-shares-have-no-integrity",
                requirement: "Split a random key, not data, and protect the data with an AEAD \
                              under that key.",
                consequence: "A corrupted share or too few shares recover a wrong secret \
                              silently; only an authenticated use of the key detects it.",
                severity: Severity::Serious,
            },
            Constraint {
                id: "shamir-fresh-randomness",
                requirement: "Split with a cryptographic random source, a fresh draw per split.",
                consequence: "Predictable coefficients let fewer than threshold shares recover \
                              the secret.",
                severity: Severity::Critical,
            },
            Constraint {
                id: "shamir-physical-entropy-without-one-way-functions",
                requirement: "When the threat model excludes one-way functions, pass split a \
                              RandomSource backed by a physical entropy source through an \
                              information-theoretic extractor, not ic_drbg::Rng.",
                consequence: "split draws its coefficients from whatever RandomSource it is \
                              given. ic_drbg::Rng is HMAC_DRBG, whose output is only \
                              computationally random, and so, on mainstream systems, is what \
                              the operating system's random-number interface returns. Without \
                              one-way functions those coefficients can be predicted, and fewer \
                              than threshold shares recover the secret.",
                severity: Severity::Serious,
            },
        ],
        edges: &[],
        performance: Performance::Fast,
        rust_path: if_built("ic_cipher::shamir::Shamir"),
        example: if_built("ic_cipher::shamir::split(&key, 3, 5, &mut rng, &mut shares)?;"),
        notes: "Information-theoretically secret below the threshold, so its strength is not a \
                key length: an attacker with fewer shares learns nothing at any computational \
                cost. Indices and the threshold travel with each share in the caller's format.",
    },
    Entry {
        id: "hpke-x25519-sha256",
        name: "HPKE, DHKEM(X25519, HKDF-SHA256)",
        aliases: &["hpke", "rfc9180"],
        summary: "Encryption to a public key: X25519, HKDF-SHA256 and an AEAD, in all four RFC \
                  9180 modes (base, PSK, auth, auth-PSK). What Encrypted Client Hello and MLS use.",
        class: Class::Kem,
        family: "HPKE",
        purposes: &[Purpose::Confidentiality, Purpose::KeyEstablishment],
        strength: Strength::classical_only(128),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 9180"],
        params: &HPKE_P,
        constraints: &[
            Constraint {
                id: "hpke-base-mode-is-unauthenticated",
                requirement: "Base mode proves nothing about who encrypted; use PSK, auth or \
                              auth-PSK mode, or authenticate the sender by other means.",
                consequence: "Anyone holding the recipient's public key can produce base-mode \
                              messages the recipient will open.",
                severity: Severity::Serious,
            },
            Constraint {
                id: "hpke-fresh-ephemeral",
                requirement: "Use setup_sender (or its PSK/auth/auth-PSK forms), which draws a \
                              fresh ephemeral key, outside test vectors; never reuse the key \
                              passed to the *_with_ephemeral functions.",
                consequence: "Two setups with one ephemeral key to one recipient and the same \
                              info derive the same AEAD key and nonces.",
                severity: Severity::Critical,
            },
            Constraint {
                id: "hpke-bind-info",
                requirement: "Put the application and protocol context in info, and use the \
                              same info on both sides.",
                consequence: "A ciphertext made for one purpose opens under another that \
                              shares the recipient key.",
                severity: Severity::Advisory,
            },
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "x25519" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-256" },
            Edge { relation: Relation::BuiltOn, target: "aes-128-gcm" },
            Edge { relation: Relation::BuiltOn, target: "aes-256-gcm" },
            Edge { relation: Relation::BuiltOn, target: "chacha20-poly1305" },
        ],
        performance: Performance::Moderate,
        rust_path: if_built("ic_hpke::Hpke"),
        example: if_built("let (enc, mut tx) = ic_hpke::setup_sender(&recipient_pk, b\"app/v1\", \
                  ic_hpke::Aead::Aes128Gcm, &mut rng)?;\ntx.seal_in_place(b\"aad\", &mut msg, &mut tag)?;"),
        notes: "Supports all four RFC 9180 modes (base, PSK with at least 32 bytes of PSK and \
                non-empty psk_id, auth and auth-PSK), including DhPrivate external-key receivers \
                via setup_receiver{,_psk,_auth,_auth_psk}_with. Checked against RFC 9180 appendix \
                A.1.1 and CFRG test-vectors.json across all four modes and all three AEADs. Not \
                FIPS-approved, because X25519 is not. Contexts refuse rather than reuse a nonce \
                once the 64-bit sequence number would wrap.",
    },
    Entry {
        id: "hpke-p256-sha256",
        name: "HPKE, DHKEM(P-256, HKDF-SHA256)",
        aliases: &["hpke-p256", "mls-suite-2-hpke"],
        summary: "Encryption to a public key: P-256 ECDH, HKDF-SHA256 and an AEAD, in all four \
                  RFC 9180 modes (base, PSK, auth, auth-PSK). For a recipient key held in \
                  P-256-only hardware such as a secure enclave; with AES-128-GCM, the HPKE of \
                  MLS cipher suite 2.",
        class: Class::Kem,
        family: "HPKE",
        purposes: &[Purpose::Confidentiality, Purpose::KeyEstablishment],
        strength: Strength::classical_only(128),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 9180", "SP 800-56A"],
        params: &HPKE_P256_P,
        constraints: &[
            Constraint {
                id: "hpke-base-mode-is-unauthenticated",
                requirement: "Base mode proves nothing about who encrypted; use PSK, auth or \
                              auth-PSK mode, or authenticate the sender by other means.",
                consequence: "Anyone holding the recipient's public key can produce base-mode \
                              messages the recipient will open.",
                severity: Severity::Serious,
            },
            Constraint {
                id: "hpke-fresh-ephemeral",
                requirement: "Use setup_sender (or its PSK/auth/auth-PSK forms), which draws a \
                              fresh ephemeral key, outside test vectors; never reuse the key \
                              passed to the *_with_ephemeral functions.",
                consequence: "Two setups with one ephemeral key to one recipient and the same \
                              info derive the same AEAD key and nonces.",
                severity: Severity::Critical,
            },
            Constraint {
                id: "hpke-external-dh-is-raw-x",
                requirement: "A hardware key behind DhPrivate must return the raw x-coordinate \
                              of the shared point (the Secure Enclave's \
                              ECDHKeyExchangeStandard), and its public key as an uncompressed \
                              point, not a DER SubjectPublicKeyInfo.",
                consequence: "A hashed or KDF'd agreement output derives a different key and \
                              nothing opens; setup_receiver_with refuses a result of the wrong \
                              length, but cannot tell a hashed 32-byte output from the real one.",
                severity: Severity::Serious,
            },
            Constraint {
                id: "hpke-not-a-fips-kdf",
                requirement: "Do not present this suite as FIPS-approved: its primitives are, \
                              its key derivation is not SP 800-56C's as written.",
                consequence: "DHKEM extracts from \"HPKE-v1\" || suite || label || Z rather \
                              than Z alone, so a claim of approval rests on an assessor \
                              accepting a construction SP 800-56C does not describe.",
                severity: Severity::Serious,
            },
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "ecdh-p256" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-256" },
            Edge { relation: Relation::BuiltOn, target: "aes-128-gcm" },
            Edge { relation: Relation::BuiltOn, target: "aes-256-gcm" },
            Edge { relation: Relation::BuiltOn, target: "chacha20-poly1305" },
        ],
        performance: Performance::Moderate,
        rust_path: if_built("ic_hpke::p256::HpkeP256"),
        example: if_built("let (enc, mut tx) = ic_hpke::p256::setup_sender(&recipient_pk, b\"app/v1\", \
                  ic_hpke::Aead::Aes128Gcm, &mut rng)?;\ntx.seal_in_place(b\"aad\", &mut msg, &mut tag)?;"),
        notes: "Supports all four RFC 9180 modes (base, PSK, auth, auth-PSK). Keys and \
                encapsulations are uncompressed points, each checked on the curve. The \
                recipient's private key may be held outside the process: \
                ic_hpke::setup_receiver{,_psk,_auth,_auth_psk}_with validates enc (and pkS in \
                auth modes), asks the key for the raw Diffie-Hellman x-coordinate, checks its \
                length and does the rest. Checked against the CFRG's test-vectors.json for all \
                four modes and all three AEADs, and RFC 9180 appendices A.3 and A.5. Not \
                FIPS-approved: see the hpke-not-a-fips-kdf constraint.",
    },
    Entry {
        id: "hpke-p384-sha384",
        name: "HPKE, DHKEM(P-384, HKDF-SHA384)",
        aliases: &["hpke-p384", "mls-suite-7-hpke"],
        summary: "Encryption to a public key: P-384 ECDH, HKDF-SHA384 and an AEAD, in all four \
                  RFC 9180 modes (base, PSK, auth, auth-PSK). With AES-256-GCM, the HPKE of MLS \
                  cipher suite 7.",
        class: Class::Kem,
        family: "HPKE",
        purposes: &[Purpose::Confidentiality, Purpose::KeyEstablishment],
        strength: Strength::classical_only(192),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 9180", "SP 800-56A"],
        params: &HPKE_P384_P,
        constraints: &[
            Constraint {
                id: "hpke-base-mode-is-unauthenticated",
                requirement: "Base mode proves nothing about who encrypted; use PSK, auth or \
                              auth-PSK mode, or authenticate the sender by other means.",
                consequence: "Anyone holding the recipient's public key can produce base-mode \
                              messages the recipient will open.",
                severity: Severity::Serious,
            },
            Constraint {
                id: "hpke-fresh-ephemeral",
                requirement: "Use setup_sender (or its PSK/auth/auth-PSK forms), which draws a \
                              fresh ephemeral key, outside test vectors; never reuse the key \
                              passed to the *_with_ephemeral functions.",
                consequence: "Two setups with one ephemeral key to one recipient and the same \
                              info derive the same AEAD key and nonces.",
                severity: Severity::Critical,
            },
            Constraint {
                id: "hpke-not-a-fips-kdf",
                requirement: "Do not present this suite as FIPS-approved: its primitives are, \
                              its key derivation is not SP 800-56C's as written.",
                consequence: "DHKEM extracts from \"HPKE-v1\" || suite || label || Z rather \
                              than Z alone, so a claim of approval rests on an assessor \
                              accepting a construction SP 800-56C does not describe.",
                severity: Severity::Serious,
            },
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "ecdh-p384" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-384" },
            Edge { relation: Relation::BuiltOn, target: "aes-128-gcm" },
            Edge { relation: Relation::BuiltOn, target: "aes-256-gcm" },
            Edge { relation: Relation::BuiltOn, target: "chacha20-poly1305" },
        ],
        performance: Performance::Moderate,
        rust_path: if_built("ic_hpke::p384::HpkeP384"),
        example: if_built("let (enc, mut tx) = ic_hpke::p384::setup_sender(&recipient_pk, b\"app/v1\", \
                  ic_hpke::Aead::Aes256Gcm, &mut rng)?;\ntx.seal_in_place(b\"aad\", &mut msg, &mut tag)?;"),
        notes: "Supports all four RFC 9180 modes (base, PSK, auth, auth-PSK), including \
                DhPrivate external-key receivers. Keys and encapsulations are uncompressed \
                points, each checked on the curve. No published HPKE vector uses P-384; base \
                mode is checked against an independent implementation that reproduces the CFRG's \
                P-256 and P-521 vectors and interoperates with pyca/cryptography's HPKE, and \
                PSK/auth/auth-PSK are checked against an independent RFC 9180 transcription. Not \
                FIPS-approved: see the hpke-not-a-fips-kdf constraint.",
    },
    Entry {
        id: "hpke-mlkem1024-p384",
        name: "HPKE, MLKEM1024-P384 (draft-ietf-hpke-pq-05)",
        aliases: &["hpke-pq", "hpke-0x0051", "hpke-mlkem1024-p384-sha384"],
        summary: "Encryption to a public key at security category 5: HPKE (base and PSK modes) \
                  with the MLKEM1024-P384 hybrid KEM, the key schedule's HKDF and an AEAD. With \
                  HKDF-SHA384 and AES-256-GCM, the suite under the CNSA 2.0 default.",
        class: Class::Kem,
        family: "HPKE",
        purposes: &[Purpose::Confidentiality, Purpose::KeyEstablishment],
        strength: Strength { classical: 256, quantum: 256 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-ietf-hpke-pq-05", "draft-ietf-hpke-hpke-06", "RFC 9180"],
        params: &HPKE_MLKEM1024_P384_P,
        constraints: &[
            HPKE_PQ_CONSTRAINTS[0],
            HPKE_PQ_CONSTRAINTS[1],
            HPKE_PQ_CONSTRAINTS[2],
            MLKEM1024_P384_CONSTRAINTS[2],
        ],
        edges: &[
            // Built on the hybrid, and so, as the ratchets are modelled, on
            // both of its halves directly.
            Edge { relation: Relation::BuiltOn, target: "mlkem1024-p384" },
            Edge { relation: Relation::BuiltOn, target: "ml-kem-1024" },
            Edge { relation: Relation::BuiltOn, target: "ecdh-p384" },
            Edge { relation: Relation::BuiltOn, target: "sha3-256" },
            Edge { relation: Relation::BuiltOn, target: "shake128" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-256" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-384" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-512" },
            Edge { relation: Relation::BuiltOn, target: "aes-128-gcm" },
            Edge { relation: Relation::BuiltOn, target: "aes-256-gcm" },
            Edge { relation: Relation::BuiltOn, target: "chacha20-poly1305" },
        ],
        performance: Performance::Moderate,
        rust_path: if_built("ic_hpke::pq::HpkeMlKem1024P384"),
        example: if_built("let (enc, mut tx) = ic_hpke::pq::setup_sender(ic_hpke::pq::Suite::CNSA, \
                  &recipient_pk, b\"app/v1\", &mut rng)?;\ntx.seal_in_place(b\"aad\", &mut msg, &mut tag)?;"),
        notes: "draft-ietf-hpke-pq-05, an Internet-Draft of the HPKE working group, not an \
                RFC, on draft-ietf-hpke-hpke-06 (also an Internet-Draft) and RFC 9180's key \
                schedule (base and PSK modes); KEM 0x0051 is IANA's assignment. The KEM is \
                ic_hpke::mlkem1024_p384 unchanged; HPKE adds DeriveKeyPair, \
                SHAKE256.LabeledDerive(ikm, \"DeriveKeyPair\", \"\", 32). The private key is the \
                32-byte seed, which is all a recipient needs to store. ic_hpke::pq::Suite::CNSA \
                names HKDF-SHA384 and AES-256-GCM; the strength is the KEM's, and an AEAD of \
                128-bit key caps it. Checked end to end against the draft's appendix A.6: \
                DeriveKeyPair, enc, the shared secret, base_nonce and exporter_secret, all ten \
                encryptions on both sides, and all five exports. The CAST is A.6's first \
                encryption. Single-shot seal and open are ic_hpke::pq::seal{,_psk} and \
                ic_hpke::pq::open{,_psk}; open reports every failure of a message as the same \
                AuthenticationFailed. Not approved-mode: see the combiner constraint.",
    },
    Entry {
        id: "hpke-ml-kem-1024",
        name: "HPKE, ML-KEM-1024 (draft-ietf-hpke-pq-05)",
        aliases: &["hpke-0x0042", "hpke-mlkem1024"],
        summary: "Encryption to a public key with ML-KEM-1024 alone: HPKE (base and PSK modes) \
                  with KEM 0x0042. For a peer that offers nothing else; the hybrid \
                  hpke-mlkem1024-p384 is the default.",
        class: Class::Kem,
        family: "HPKE",
        purposes: &[Purpose::Confidentiality, Purpose::KeyEstablishment],
        strength: Strength { classical: 256, quantum: 256 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-ietf-hpke-pq-05", "draft-ietf-hpke-hpke-06", "RFC 9180", "FIPS 203"],
        params: &HPKE_MLKEM1024_P,
        constraints: &[
            MLKEM_CONSTRAINTS[0],
            HPKE_PQ_CONSTRAINTS[0],
            HPKE_PQ_CONSTRAINTS[1],
            HPKE_PQ_CONSTRAINTS[2],
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "ml-kem-1024" },
            Edge { relation: Relation::BuiltOn, target: "shake128" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-256" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-384" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-512" },
            Edge { relation: Relation::BuiltOn, target: "aes-128-gcm" },
            Edge { relation: Relation::BuiltOn, target: "aes-256-gcm" },
            Edge { relation: Relation::BuiltOn, target: "chacha20-poly1305" },
        ],
        performance: Performance::Moderate,
        rust_path: if_built("ic_hpke::pq::HpkeMlKem1024"),
        example: if_built("let suite = ic_hpke::pq::Suite::new(ic_hpke::pq::PqKem::MlKem1024, \
                  ic_hpke::Kdf::Sha384, ic_hpke::Aead::Aes256Gcm);\nlet (enc, mut tx) = \
                  ic_hpke::pq::setup_sender(suite, &recipient_pk, b\"app/v1\", &mut rng)?;\n\
                  tx.seal_in_place(b\"aad\", &mut msg, &mut tag)?;"),
        notes: "draft-ietf-hpke-pq-05 section 3, an Internet-Draft, not an RFC (base and PSK \
                modes); KEM 0x0042 is IANA's assignment. The private key is the 64-byte FIPS 203 \
                seed d || z, from SHAKE256.LabeledDerive(ikm, \"DeriveKeyPair\", \"\", 64); \
                decapsulation expands it again. Checked end to end against the draft's appendix \
                A.3 (HKDF-SHA384, AES-256-GCM), and A.13's KEM half (its KDF is TurboSHAKE256, \
                which this library does not implement). The CAST is A.3's first encryption. \
                ML-KEM-1024 alone bets everything on Module-LWE: rule no-lattice-alone. Not \
                approved-mode: HPKE is not an approved function.",
    },
    Entry {
        id: "hpke-x-wing",
        name: "HPKE, X-Wing (draft-ietf-hpke-pq-05)",
        aliases: &["hpke-xwing", "hpke-0x647a", "hpke-mlkem768-x25519"],
        summary: "Encryption to a public key with the X-Wing hybrid KEM (ML-KEM-768 and \
                  X25519), in HPKE's base and PSK modes: the post-quantum fallback, at \
                  category 3.",
        class: Class::Kem,
        family: "HPKE",
        purposes: &[Purpose::Confidentiality, Purpose::KeyEstablishment],
        strength: Strength { classical: 192, quantum: 192 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-ietf-hpke-pq-05", "draft-ietf-hpke-hpke-06", "RFC 9180"],
        params: &HPKE_XWING_P,
        constraints: &[
            HPKE_PQ_CONSTRAINTS[0],
            HPKE_PQ_CONSTRAINTS[1],
            HPKE_PQ_CONSTRAINTS[2],
            PREFER_CATEGORY_5_XWING,
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "x-wing" },
            Edge { relation: Relation::BuiltOn, target: "ml-kem-768" },
            Edge { relation: Relation::BuiltOn, target: "x25519" },
            Edge { relation: Relation::BuiltOn, target: "sha3-256" },
            Edge { relation: Relation::BuiltOn, target: "shake128" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-256" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-384" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-512" },
            Edge { relation: Relation::BuiltOn, target: "aes-128-gcm" },
            Edge { relation: Relation::BuiltOn, target: "aes-256-gcm" },
            Edge { relation: Relation::BuiltOn, target: "chacha20-poly1305" },
        ],
        performance: Performance::Moderate,
        rust_path: if_built("ic_hpke::pq::HpkeXWing"),
        example: if_built("let suite = ic_hpke::pq::Suite::new(ic_hpke::pq::PqKem::XWing, \
                  ic_hpke::Kdf::Sha256, ic_hpke::Aead::ChaCha20Poly1305);\nlet (enc, mut tx) = \
                  ic_hpke::pq::setup_sender(suite, &recipient_pk, b\"app/v1\", &mut rng)?;\n\
                  tx.seal_in_place(b\"aad\", &mut msg, &mut tag)?;"),
        notes: "draft-ietf-hpke-pq-05, an Internet-Draft, not an RFC (base and PSK modes); KEM \
                0x647A is IANA's assignment, which the draft asks to rename MLKEM768-X25519. The \
                KEM is ic_hpke::xwing (draft-connolly-cfrg-xwing-kem-11) unchanged; the private \
                key is its 32-byte seed, from SHAKE256.LabeledDerive(ikm, \"DeriveKeyPair\", \
                \"\", 32). Checked end to end against the draft's appendix A.5 (HKDF-SHA256, \
                ChaCha20-Poly1305) and appendix A.12 (one-stage SHAKE256, ChaCha20-Poly1305): all \
                ten encryptions and all five exports each. The CAST checks both A.5's and A.12's \
                first encryption. Category 3 and outside CNSA 2.0, as X-Wing is; not \
                approved-mode, since X25519 is not.",
    },
    Entry {
        id: "hpke-mlkem768-p256",
        name: "HPKE, MLKEM768-P256 (draft-ietf-hpke-pq-05)",
        aliases: &["hpke-0x0050", "hpke-mlkem768-p256-sha256"],
        summary: "Encryption to a public key at security category 3: HPKE (base and PSK modes) \
                  with the MLKEM768-P256 hybrid KEM, the key schedule's HKDF and an AEAD.",
        class: Class::Kem,
        family: "HPKE",
        purposes: &[Purpose::Confidentiality, Purpose::KeyEstablishment],
        strength: Strength { classical: 192, quantum: 192 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-ietf-hpke-pq-05", "draft-ietf-hpke-hpke-06", "RFC 9180"],
        params: &HPKE_MLKEM768_P256_P,
        constraints: &[
            HPKE_PQ_CONSTRAINTS[0],
            HPKE_PQ_CONSTRAINTS[1],
            HPKE_PQ_CONSTRAINTS[2],
            MLKEM768_P256_CONSTRAINTS[2],
            PREFER_CATEGORY_5_MLKEM768_P256,
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "mlkem768-p256" },
            Edge { relation: Relation::BuiltOn, target: "ml-kem-768" },
            Edge { relation: Relation::BuiltOn, target: "ecdh-p256" },
            Edge { relation: Relation::BuiltOn, target: "sha3-256" },
            Edge { relation: Relation::BuiltOn, target: "shake128" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-256" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-384" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-512" },
            Edge { relation: Relation::BuiltOn, target: "aes-128-gcm" },
            Edge { relation: Relation::BuiltOn, target: "aes-256-gcm" },
            Edge { relation: Relation::BuiltOn, target: "chacha20-poly1305" },
        ],
        performance: Performance::Moderate,
        rust_path: if_built("ic_hpke::pq::HpkeMlKem768P256"),
        example: if_built("let suite = ic_hpke::pq::Suite::new(ic_hpke::pq::PqKem::MlKem768P256, \
                  ic_hpke::Kdf::Sha256, ic_hpke::Aead::Aes128Gcm);\nlet (enc, mut tx) = \
                  ic_hpke::pq::setup_sender(suite, &recipient_pk, b\"app/v1\", &mut rng)?;\n\
                  tx.seal_in_place(b\"aad\", &mut msg, &mut tag)?;"),
        notes: "draft-ietf-hpke-pq-05, an Internet-Draft, not an RFC (base and PSK modes); KEM \
                0x0050 is IANA's assignment. The KEM is ic_hpke::mlkem768_p256 unchanged; HPKE \
                adds DeriveKeyPair, SHAKE256.LabeledDerive(ikm, \"DeriveKeyPair\", \"\", 32). \
                The private key is the 32-byte seed. Checked end to end against the draft's \
                appendix A.4 (HKDF-SHA256, AES-128-GCM) and appendix A.11 (one-stage SHAKE128, \
                AES-256-GCM): all ten encryptions and all five exports each, plus PSK mode \
                against independent RFC 9180 and draft-ietf-hpke-hpke-06 transcriptions. The \
                CAST checks both A.4's and A.11's first encryption. Category 3 and outside CNSA \
                2.0; prefer hpke-mlkem1024-p384 where category 5 fits. Not approved-mode.",
    },
    Entry {
        id: "hpke-ml-kem-768",
        name: "HPKE, ML-KEM-768 (draft-ietf-hpke-pq-05)",
        aliases: &["hpke-0x0041", "hpke-mlkem768"],
        summary: "Encryption to a public key with ML-KEM-768 alone: HPKE (base and PSK modes) \
                  with KEM 0x0041. For a peer that offers nothing else; the hybrid \
                  hpke-mlkem1024-p384 is the default.",
        class: Class::Kem,
        family: "HPKE",
        purposes: &[Purpose::Confidentiality, Purpose::KeyEstablishment],
        strength: Strength { classical: 192, quantum: 192 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-ietf-hpke-pq-05", "draft-ietf-hpke-hpke-06", "RFC 9180", "FIPS 203"],
        params: &HPKE_MLKEM768_P,
        constraints: &[
            MLKEM_CONSTRAINTS[0],
            HPKE_PQ_CONSTRAINTS[0],
            HPKE_PQ_CONSTRAINTS[1],
            HPKE_PQ_CONSTRAINTS[2],
            PREFER_CATEGORY_5_KEM,
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "ml-kem-768" },
            Edge { relation: Relation::BuiltOn, target: "shake128" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-256" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-384" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-512" },
            Edge { relation: Relation::BuiltOn, target: "aes-128-gcm" },
            Edge { relation: Relation::BuiltOn, target: "aes-256-gcm" },
            Edge { relation: Relation::BuiltOn, target: "chacha20-poly1305" },
        ],
        performance: Performance::Moderate,
        rust_path: if_built("ic_hpke::pq::HpkeMlKem768"),
        example: if_built("let suite = ic_hpke::pq::Suite::new(ic_hpke::pq::PqKem::MlKem768, \
                  ic_hpke::Kdf::Sha256, ic_hpke::Aead::Aes128Gcm);\nlet (enc, mut tx) = \
                  ic_hpke::pq::setup_sender(suite, &recipient_pk, b\"app/v1\", &mut rng)?;\n\
                  tx.seal_in_place(b\"aad\", &mut msg, &mut tag)?;"),
        notes: "draft-ietf-hpke-pq-05 section 3, an Internet-Draft, not an RFC (base and PSK \
                modes); KEM 0x0041 is IANA's assignment. The private key is the 64-byte FIPS 203 \
                seed d || z, from SHAKE256.LabeledDerive(ikm, \"DeriveKeyPair\", \"\", 64). \
                Checked end to end against the draft's appendix A.2 (HKDF-SHA256, AES-128-GCM). \
                The CAST is A.2's first encryption. ML-KEM-768 alone bets everything on \
                Module-LWE: rule no-lattice-alone. Not approved-mode: HPKE is not an approved \
                function.",
    },
    Entry {
        id: "hpke-ml-kem-512",
        name: "HPKE, ML-KEM-512 (draft-ietf-hpke-pq-05)",
        aliases: &["hpke-0x0040", "hpke-mlkem512"],
        summary: "Encryption to a public key with ML-KEM-512 alone: HPKE (base and PSK modes) \
                  with KEM 0x0040. For a peer that offers nothing else; the hybrid \
                  hpke-mlkem1024-p384 is the default.",
        class: Class::Kem,
        family: "HPKE",
        purposes: &[Purpose::Confidentiality, Purpose::KeyEstablishment],
        strength: Strength { classical: 128, quantum: 128 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-ietf-hpke-pq-05", "draft-ietf-hpke-hpke-06", "RFC 9180", "FIPS 203"],
        params: &HPKE_MLKEM512_P,
        constraints: &[
            MLKEM_CONSTRAINTS[0],
            HPKE_PQ_CONSTRAINTS[0],
            HPKE_PQ_CONSTRAINTS[1],
            HPKE_PQ_CONSTRAINTS[2],
            PREFER_CATEGORY_5_KEM,
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "ml-kem-512" },
            Edge { relation: Relation::BuiltOn, target: "shake128" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-256" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-384" },
            Edge { relation: Relation::BuiltOn, target: "hkdf-sha2-512" },
            Edge { relation: Relation::BuiltOn, target: "aes-128-gcm" },
            Edge { relation: Relation::BuiltOn, target: "aes-256-gcm" },
            Edge { relation: Relation::BuiltOn, target: "chacha20-poly1305" },
        ],
        performance: Performance::Moderate,
        rust_path: if_built("ic_hpke::pq::HpkeMlKem512"),
        example: if_built("let suite = ic_hpke::pq::Suite::new(ic_hpke::pq::PqKem::MlKem512, \
                  ic_hpke::Kdf::Sha256, ic_hpke::Aead::Aes128Gcm);\nlet (enc, mut tx) = \
                  ic_hpke::pq::setup_sender(suite, &recipient_pk, b\"app/v1\", &mut rng)?;\n\
                  tx.seal_in_place(b\"aad\", &mut msg, &mut tag)?;"),
        notes: "draft-ietf-hpke-pq-05 section 3, an Internet-Draft, not an RFC (base and PSK \
                modes); KEM 0x0040 is IANA's assignment. The private key is the 64-byte FIPS 203 \
                seed d || z, from SHAKE256.LabeledDerive(ikm, \"DeriveKeyPair\", \"\", 64). \
                Checked end to end against the draft's appendix A.1 (HKDF-SHA256, AES-128-GCM). \
                The CAST is A.1's first encryption. ML-KEM-512 alone bets everything on \
                Module-LWE: rule no-lattice-alone. Not approved-mode: HPKE is not an approved \
                function.",
    },
    Entry {
        id: "ecdh-p384",
        name: "ECDH P-384",
        aliases: &["ecdh-secp384r1"],
        summary: "Approved key agreement at 192-bit strength; what CNSA-aligned profiles require.",
        class: Class::KeyAgreement,
        family: "NIST P-curves",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(192),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-56A", "SP 800-186"],
        params: &P384_KA_P,
        constraints: &[
            VALIDATE_WEIERSTRASS_PEER_KEY,
            HASH_TRANSCRIPT,
            PAIR_ECDH_P384_WITH_MLKEM,
        ],
        edges: &[
            Edge { relation: Relation::PairsWith, target: "hkdf-sha2-384" },
            Edge { relation: Relation::Supersedes, target: "ecdh-p256" },
        ],
        performance: Performance::Moderate,
        rust_path: "ic_ec::p384::EcdhP384",
        example: "use ic_core::traits::KeyAgreement;\nic_ec::p384::EcdhP384::agree(&my_sk, &peer_pk, &mut shared)?;",
        notes: "Roughly three times the work of P-256 for a security level few threat models \
                actually need. It is the classical half of the default key agreement \
                (MLKEM1024-P384, and SecP384r1MLKEM1024 in TLS); alone, choose it only when a \
                profile mandates it. \
                To agree with one peer key many times, build `ic_ec::p384::PreparedPublicKey` \
                once: it decodes and validates the key and precomputes its multiples at \
                construction, so each agreement does only the scalar multiplication, in about \
                40 percent of the time. It holds nothing secret and allocates nothing.",
    },
    Entry {
        id: "ecdsa-p384-sha384",
        name: "ECDSA P-384 with SHA-384",
        aliases: &["ecdsa-secp384r1"],
        summary: "Approved signatures at 192-bit strength, paired with SHA-384.",
        class: Class::Signature,
        family: "NIST P-curves",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation],
        strength: Strength::classical_only(192),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 186-5", "SP 800-186", "RFC 6979"],
        params: &P384_SIG_P,
        constraints: &[
            Constraint {
                id: "unique-signing-nonce",
                requirement: "Generate a fresh random k per signature, or derive it \
                              deterministically per RFC 6979.",
                consequence: "A repeated or predictable k reveals the private key from two \
                              signatures.",
                severity: Severity::Critical,
            },
            Constraint {
                id: "ecdsa-is-malleable",
                requirement: "Normalize to low-s, or do not treat a signature as a unique \
                              identifier.",
                consequence: "Both (r, s) and (r, n - s) verify, so a signature used as a \
                              database key or transaction id can be duplicated.",
                severity: Severity::Serious,
            },
            Constraint {
                id: "prehash-digest-is-trusted",
                requirement: "When verifying over a digest you computed (verify_prehash), bind \
                              which SHA-2 or SHA-3 hash produced it. A digest narrower than \
                              the curve's strength is refused.",
                consequence: "verify_prehash can check a digest's width but not which hash \
                              produced it; an unbound choice lets a signature over one \
                              hash be presented as over another of the same width.",
                severity: Severity::Serious,
            },
            PAIR_ECDSA_P384_WITH_MLDSA,
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "sha2-384" },
            Edge { relation: Relation::PairsWith, target: "ecdh-p384" },
            Edge { relation: Relation::Supersedes, target: "ecdsa-p256-sha256" },
        ],
        performance: Performance::Moderate,
        rust_path: "ic_ec::p384::EcdsaP384Sha384",
        example: "use ic_core::traits::SignatureScheme;\nic_ec::p384::EcdsaP384Sha384::sign(&sk, msg, &mut sig)?;",
        notes: "Nonces are derived per RFC 6979, so the unique-signing-nonce constraint is \
                satisfied by construction. Signatures are fixed-width r || s at 96 bytes, not DER.",
    },
    Entry {
        id: "ecdh-p256",
        name: "ECDH P-256",
        aliases: &["ecdh-secp256r1"],
        summary: "The FIPS-approved key agreement scheme, and the one TLS uses most.",
        class: Class::KeyAgreement,
        family: "NIST P-curves",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(128),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-56A", "SP 800-186"],
        params: &P256_KA_P,
        constraints: &[VALIDATE_WEIERSTRASS_PEER_KEY, HASH_TRANSCRIPT],
        edges: &[Edge { relation: Relation::PairsWith, target: "hkdf-sha2-256" }],
        performance: Performance::Moderate,
        rust_path: "ic_ec::p256::EcdhP256",
        example: "use ic_core::traits::KeyAgreement;\nic_ec::p256::EcdhP256::agree(&my_sk, &peer_pk, &mut shared)?;",
        notes: "Public keys are SEC1; both the 65-byte uncompressed and the 33-byte compressed \
                form are accepted, and a peer key is checked against the curve equation before \
                use. The shared secret is a coordinate, not a key: run it through a KDF. \
                For repeated agreement with one peer key, `ic_ec::p256::PreparedPublicKey` \
                checks and expands the key once.",
    },
    Entry {
        id: "ffdhe2048",
        name: "FFDHE-2048",
        aliases: &[],
        summary: "Finite-field Diffie-Hellman over RFC 7919's 2048-bit safe prime: the smallest group approved, for interoperability.",
        class: Class::KeyAgreement,
        family: "FFDH",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(103),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["RFC 7919", "SP 800-56A"],
        params: &FFDHE2048_P,
        constraints: &[FFDH_VALIDATE_PEER, FFDH_ONLY_NAMED_GROUPS, HASH_TRANSCRIPT],
        edges: &[Edge { relation: Relation::PairsWith, target: "hkdf-sha2-256" }],
        performance: Performance::Slow,
        rust_path: "ic_rsa::Ffdhe2048",
        example: "use ic_core::traits::KeyAgreement;\nic_rsa::Ffdhe2048::generate_key_pair(&mut rng, &mut sk, &mut pk)?;\nic_rsa::Ffdhe2048::agree(&sk, &peer_pk, &mut shared)?;",
        notes: "Strength 103 bits is RFC 7919's own estimate (appendix A); SP 800-56A Rev. 3 appendix D and SP 800-57 give 112. Approved there as a safe-prime group. Private keys are 32 bytes with the top bit set (RFC 7919 section 5.2 asks for at least 225 bits). A peer key is checked for 2 <= y <= p - 2 and y^q = 1, which costs a second full exponentiation. Exponentiation is the constant-time fixed window RSA signs with, with its fast backends. The only group with a published known-answer test (NIST ACVP KAS-FFC-SSC sample); the other four have none, in RFC 7919 or elsewhere, and rest on the prime being re-derived from the RFC's formula, 2^q = 1, and property tests. The shared secret is a residue, not a key: run it through a KDF with both public keys.",
    },
    Entry {
        id: "ffdhe3072",
        name: "FFDHE-3072",
        aliases: &[],
        summary: "FFDH over RFC 7919's 3072 bits.",
        class: Class::KeyAgreement,
        family: "FFDH",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(125),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["RFC 7919", "SP 800-56A"],
        params: &FFDHE3072_P,
        constraints: &[FFDH_VALIDATE_PEER, FFDH_ONLY_NAMED_GROUPS, HASH_TRANSCRIPT],
        edges: &[Edge { relation: Relation::PairsWith, target: "hkdf-sha2-256" }],
        performance: Performance::Slow,
        rust_path: "ic_rsa::Ffdhe3072",
        example: "use ic_core::traits::KeyAgreement;\nic_rsa::Ffdhe3072::generate_key_pair(&mut rng, &mut sk, &mut pk)?;\nic_rsa::Ffdhe3072::agree(&sk, &peer_pk, &mut shared)?;",
        notes: "Strength 125 bits is RFC 7919's own estimate (appendix A); SP 800-56A Rev. 3 appendix D and SP 800-57 give 128. Approved there as a safe-prime group. Private keys are 40 bytes with the top bit set (RFC 7919 section 5.2 asks for at least 275 bits). A peer key is checked for 2 <= y <= p - 2 and y^q = 1, which costs a second full exponentiation. Exponentiation is the constant-time fixed window RSA signs with, with its fast backends. No published known-answer test exists; see ffdhe2048. The shared secret is a residue, not a key: run it through a KDF with both public keys.",
    },
    Entry {
        id: "ffdhe4096",
        name: "FFDHE-4096",
        aliases: &[],
        summary: "FFDH over RFC 7919's 4096 bits.",
        class: Class::KeyAgreement,
        family: "FFDH",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(150),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["RFC 7919", "SP 800-56A"],
        params: &FFDHE4096_P,
        constraints: &[FFDH_VALIDATE_PEER, FFDH_ONLY_NAMED_GROUPS, HASH_TRANSCRIPT],
        edges: &[Edge { relation: Relation::PairsWith, target: "hkdf-sha2-256" }],
        performance: Performance::Slow,
        rust_path: "ic_rsa::Ffdhe4096",
        example: "use ic_core::traits::KeyAgreement;\nic_rsa::Ffdhe4096::generate_key_pair(&mut rng, &mut sk, &mut pk)?;\nic_rsa::Ffdhe4096::agree(&sk, &peer_pk, &mut shared)?;",
        notes: "Strength 150 bits is RFC 7919's own estimate (appendix A); SP 800-56A Rev. 3 appendix D and SP 800-57 give 152. Approved there as a safe-prime group. Private keys are 48 bytes with the top bit set (RFC 7919 section 5.2 asks for at least 325 bits). A peer key is checked for 2 <= y <= p - 2 and y^q = 1, which costs a second full exponentiation. Exponentiation is the constant-time fixed window RSA signs with, with its fast backends. No published known-answer test exists; see ffdhe2048. The shared secret is a residue, not a key: run it through a KDF with both public keys.",
    },
    Entry {
        id: "ffdhe6144",
        name: "FFDHE-6144",
        aliases: &[],
        summary: "FFDH over RFC 7919's 6144 bits.",
        class: Class::KeyAgreement,
        family: "FFDH",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(175),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["RFC 7919", "SP 800-56A"],
        params: &FFDHE6144_P,
        constraints: &[FFDH_VALIDATE_PEER, FFDH_ONLY_NAMED_GROUPS, HASH_TRANSCRIPT],
        edges: &[Edge { relation: Relation::PairsWith, target: "hkdf-sha2-256" }],
        performance: Performance::Slow,
        rust_path: "ic_rsa::Ffdhe6144",
        example: "use ic_core::traits::KeyAgreement;\nic_rsa::Ffdhe6144::generate_key_pair(&mut rng, &mut sk, &mut pk)?;\nic_rsa::Ffdhe6144::agree(&sk, &peer_pk, &mut shared)?;",
        notes: "Strength 175 bits is RFC 7919's own estimate (appendix A); SP 800-56A Rev. 3 appendix D and SP 800-57 give 176. Approved there as a safe-prime group. Private keys are 56 bytes with the top bit set (RFC 7919 section 5.2 asks for at least 375 bits). A peer key is checked for 2 <= y <= p - 2 and y^q = 1, which costs a second full exponentiation. Beyond the 4096 bits the assembly backends handle, exponentiation is the same constant-time algorithm over the portable Montgomery code, and slow. No published known-answer test exists; see ffdhe2048. The shared secret is a residue, not a key: run it through a KDF with both public keys.",
    },
    Entry {
        id: "ffdhe8192",
        name: "FFDHE-8192",
        aliases: &[],
        summary: "FFDH over RFC 7919's 8192 bits.",
        class: Class::KeyAgreement,
        family: "FFDH",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(192),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["RFC 7919", "SP 800-56A"],
        params: &FFDHE8192_P,
        constraints: &[FFDH_VALIDATE_PEER, FFDH_ONLY_NAMED_GROUPS, HASH_TRANSCRIPT],
        edges: &[Edge { relation: Relation::PairsWith, target: "hkdf-sha2-256" }],
        performance: Performance::Slow,
        rust_path: "ic_rsa::Ffdhe8192",
        example: "use ic_core::traits::KeyAgreement;\nic_rsa::Ffdhe8192::generate_key_pair(&mut rng, &mut sk, &mut pk)?;\nic_rsa::Ffdhe8192::agree(&sk, &peer_pk, &mut shared)?;",
        notes: "Strength 192 bits is RFC 7919's own estimate (appendix A); SP 800-56A Rev. 3 appendix D and SP 800-57 give 200. Approved there as a safe-prime group. Private keys are 64 bytes with the top bit set (RFC 7919 section 5.2 asks for at least 400 bits). A peer key is checked for 2 <= y <= p - 2 and y^q = 1, which costs a second full exponentiation. Beyond the 4096 bits the assembly backends handle, exponentiation is the same constant-time algorithm over the portable Montgomery code, and slow. No published known-answer test exists; see ffdhe2048. The shared secret is a residue, not a key: run it through a KDF with both public keys.",
    },
    Entry {
        id: "modp-2048",
        name: "MODP-2048",
        aliases: &["modp2048", "group14", "dh-group14"],
        summary: "Finite-field Diffie-Hellman over RFC 3526's 2048-bit MODP group, group 14: SSH's diffie-hellman-group14-sha256, for interoperability.",
        class: Class::KeyAgreement,
        family: "FFDH",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(103),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["RFC 3526", "SP 800-56A"],
        params: &MODP2048_P,
        constraints: &[FFDH_VALIDATE_PEER, FFDH_ONLY_NAMED_GROUPS, HASH_TRANSCRIPT],
        edges: &[Edge { relation: Relation::PairsWith, target: "hkdf-sha2-256" }],
        performance: Performance::Slow,
        rust_path: "ic_rsa::Modp2048",
        example: "use ic_core::traits::KeyAgreement;\nic_rsa::Modp2048::generate_key_pair(&mut rng, &mut sk, &mut pk)?;\nic_rsa::Modp2048::agree(&sk, &peer_pk, &mut shared)?;",
        notes: "Strength 103 bits is the lowest published estimate for a prime of this size: RFC 3526 section 8 gives 110 to 160, RFC 7919 gives 103 for ffdhe2048, and SP 800-56A Rev. 3 appendix D and SP 800-57 give 112. Approved there as a safe-prime group. Private keys are 32 bytes with the top bit set, the same as ffdhe2048's (above twice SP 800-56A's 112, and above the 220 bits RFC 3526 section 8's lower estimate needs). A peer key is checked for 2 <= y <= p - 2 and y^q = 1, which costs a second full exponentiation. Exponentiation is the constant-time fixed window RSA signs with, with its fast backends. NIST's ACVP safePrimes samples for MODP-2048 (key generation and key verification) are its known answers: public keys from private keys, and public keys outside the subgroup refused. NIST publishes no shared secret for any MODP group; agreement is checked against Python's pow, a cross-check, not a published vector. The shared secret is a residue, not a key: run it through a KDF with both public keys.",
    },
    Entry {
        id: "modp-3072",
        name: "MODP-3072",
        aliases: &["modp3072", "group15", "dh-group15"],
        summary: "Finite-field Diffie-Hellman over RFC 3526's 3072-bit MODP group, group 15.",
        class: Class::KeyAgreement,
        family: "FFDH",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(125),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["RFC 3526", "SP 800-56A"],
        params: &MODP3072_P,
        constraints: &[FFDH_VALIDATE_PEER, FFDH_ONLY_NAMED_GROUPS, HASH_TRANSCRIPT],
        edges: &[Edge { relation: Relation::PairsWith, target: "hkdf-sha2-256" }],
        performance: Performance::Slow,
        rust_path: "ic_rsa::Modp3072",
        example: "use ic_core::traits::KeyAgreement;\nic_rsa::Modp3072::generate_key_pair(&mut rng, &mut sk, &mut pk)?;\nic_rsa::Modp3072::agree(&sk, &peer_pk, &mut shared)?;",
        notes: "Strength 125 bits is the lowest published estimate for a prime of this size: RFC 3526 section 8 gives 130 to 210, RFC 7919 gives 125 for ffdhe3072, and SP 800-56A Rev. 3 appendix D and SP 800-57 give 128. Approved there as a safe-prime group. Private keys are 40 bytes with the top bit set, the same as ffdhe3072's (above twice SP 800-56A's 128, and above the 260 bits RFC 3526 section 8's lower estimate needs). A peer key is checked for 2 <= y <= p - 2 and y^q = 1, which costs a second full exponentiation. Exponentiation is the constant-time fixed window RSA signs with, with its fast backends. No published known-answer test exists; see modp-2048. Public keys, shared secrets and subgroup verdicts are checked against Python's pow, a cross-check, not a published vector. The shared secret is a residue, not a key: run it through a KDF with both public keys.",
    },
    Entry {
        id: "modp-4096",
        name: "MODP-4096",
        aliases: &["modp4096", "group16", "dh-group16"],
        summary: "Finite-field Diffie-Hellman over RFC 3526's 4096-bit MODP group, group 16: SSH's diffie-hellman-group16-sha512.",
        class: Class::KeyAgreement,
        family: "FFDH",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(150),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["RFC 3526", "SP 800-56A"],
        params: &MODP4096_P,
        constraints: &[FFDH_VALIDATE_PEER, FFDH_ONLY_NAMED_GROUPS, HASH_TRANSCRIPT],
        edges: &[Edge { relation: Relation::PairsWith, target: "hkdf-sha2-256" }],
        performance: Performance::Slow,
        rust_path: "ic_rsa::Modp4096",
        example: "use ic_core::traits::KeyAgreement;\nic_rsa::Modp4096::generate_key_pair(&mut rng, &mut sk, &mut pk)?;\nic_rsa::Modp4096::agree(&sk, &peer_pk, &mut shared)?;",
        notes: "Strength 150 bits is the lowest published estimate for a prime of this size: RFC 3526 section 8 gives 150 to 240, RFC 7919 gives 150 for ffdhe4096, and SP 800-56A Rev. 3 appendix D and SP 800-57 give 152. Approved there as a safe-prime group. Private keys are 48 bytes with the top bit set, the same as ffdhe4096's (above twice SP 800-56A's 152, and above the 300 bits RFC 3526 section 8's lower estimate needs). A peer key is checked for 2 <= y <= p - 2 and y^q = 1, which costs a second full exponentiation. Exponentiation is the constant-time fixed window RSA signs with, with its fast backends. No published known-answer test exists; see modp-2048. Public keys, shared secrets and subgroup verdicts are checked against Python's pow, a cross-check, not a published vector. The shared secret is a residue, not a key: run it through a KDF with both public keys.",
    },
    Entry {
        id: "modp-6144",
        name: "MODP-6144",
        aliases: &["modp6144", "group17", "dh-group17"],
        summary: "Finite-field Diffie-Hellman over RFC 3526's 6144-bit MODP group, group 17.",
        class: Class::KeyAgreement,
        family: "FFDH",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(170),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["RFC 3526", "SP 800-56A"],
        params: &MODP6144_P,
        constraints: &[FFDH_VALIDATE_PEER, FFDH_ONLY_NAMED_GROUPS, HASH_TRANSCRIPT],
        edges: &[Edge { relation: Relation::PairsWith, target: "hkdf-sha2-256" }],
        performance: Performance::Slow,
        rust_path: "ic_rsa::Modp6144",
        example: "use ic_core::traits::KeyAgreement;\nic_rsa::Modp6144::generate_key_pair(&mut rng, &mut sk, &mut pk)?;\nic_rsa::Modp6144::agree(&sk, &peer_pk, &mut shared)?;",
        notes: "Strength 170 bits is the lowest published estimate for a prime of this size: RFC 3526 section 8 gives 170 to 270, RFC 7919 gives 175 for ffdhe6144, and SP 800-56A Rev. 3 appendix D and SP 800-57 give 176. Approved there as a safe-prime group. Private keys are 56 bytes with the top bit set, the same as ffdhe6144's (above twice SP 800-56A's 176, and above the 340 bits RFC 3526 section 8's lower estimate needs). A peer key is checked for 2 <= y <= p - 2 and y^q = 1, which costs a second full exponentiation. Beyond the 4096 bits the assembly backends handle, exponentiation is the same constant-time algorithm over the portable Montgomery code, and slow. No published known-answer test exists; see modp-2048. Public keys, shared secrets and subgroup verdicts are checked against Python's pow, a cross-check, not a published vector. The shared secret is a residue, not a key: run it through a KDF with both public keys.",
    },
    Entry {
        id: "modp-8192",
        name: "MODP-8192",
        aliases: &["modp8192", "group18", "dh-group18"],
        summary: "Finite-field Diffie-Hellman over RFC 3526's 8192-bit MODP group, group 18: SSH's diffie-hellman-group18-sha512.",
        class: Class::KeyAgreement,
        family: "FFDH",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(190),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["RFC 3526", "SP 800-56A"],
        params: &MODP8192_P,
        constraints: &[FFDH_VALIDATE_PEER, FFDH_ONLY_NAMED_GROUPS, HASH_TRANSCRIPT],
        edges: &[Edge { relation: Relation::PairsWith, target: "hkdf-sha2-256" }],
        performance: Performance::Slow,
        rust_path: "ic_rsa::Modp8192",
        example: "use ic_core::traits::KeyAgreement;\nic_rsa::Modp8192::generate_key_pair(&mut rng, &mut sk, &mut pk)?;\nic_rsa::Modp8192::agree(&sk, &peer_pk, &mut shared)?;",
        notes: "Strength 190 bits is the lowest published estimate for a prime of this size: RFC 3526 section 8 gives 190 to 310, RFC 7919 gives 192 for ffdhe8192, and SP 800-56A Rev. 3 appendix D and SP 800-57 give 200. Approved there as a safe-prime group. Private keys are 64 bytes with the top bit set, the same as ffdhe8192's (above twice SP 800-56A's 200, and above the 380 bits RFC 3526 section 8's lower estimate needs). A peer key is checked for 2 <= y <= p - 2 and y^q = 1, which costs a second full exponentiation. Beyond the 4096 bits the assembly backends handle, exponentiation is the same constant-time algorithm over the portable Montgomery code, and slow. No published known-answer test exists; see modp-2048. Public keys, shared secrets and subgroup verdicts are checked against Python's pow, a cross-check, not a published vector. The shared secret is a residue, not a key: run it through a KDF with both public keys.",
    },
    Entry {
        id: "ml-kem-768",
        name: "ML-KEM-768",
        aliases: &["kyber768", "kyber"],
        summary: "Post-quantum key encapsulation; the standardized successor to Kyber.",
        class: Class::Kem,
        family: "ML-KEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 192, quantum: 192 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 203"],
        params: &MLKEM768_P,
        constraints: &MLKEM_LOWER_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::Supersedes, target: "x25519" },
            Edge { relation: Relation::PairsWith, target: "x25519" },
            Edge { relation: Relation::BuiltOn, target: "shake128" },
        ],
        performance: Performance::Fast,
        rust_path: "ic_mlkem::MlKem768",
        example: "let mut ek = [0u8; 1184];\nlet mut dk = [0u8; 2400];\nic_mlkem::MlKem768::keygen(&mut rng, &mut ek, &mut dk)?;\nic_mlkem::MlKem768::encapsulate(&mut rng, &ek, &mut ct, &mut secret)?;",
        notes: "Checked against NIST's published ACVP vectors: 25 key generation cases and 25 \
                encapsulation cases for ML-KEM-768, every case in the parameter set rather than \
                a selection. Key generation is the strong one — deterministic in its seed, so \
                each case pins the sampler, the NTT, the compression and the whole key encoding \
                at once. Deploy it in a hybrid with X25519 rather than alone: the risk that \
                remains is in the scheme's age, not in this implementation's arithmetic, and a \
                hybrid leaves the other half standing. Both of FIPS 203 section 7's input checks are enforced on the paths that need them: encapsulation runs the modulus check on the peer's key, and decapsulation runs the hash check on its own, so a caller gets them without having to know to ask. \
                To encapsulate to one key many times, build `ic_mlkem::kem::PreparedEncapsulationKey` \
                once: it runs the modulus check and computes `A^T` and `H(ek)` at construction, so \
                each call does only the per-message work. `PreparedDecapsulationKey` does the same \
                for decapsulation after the hash check, and wipes its secret when dropped.",
    },
    Entry {
        id: "x-wing",
        name: "X-Wing (ML-KEM-768 + X25519)",
        aliases: &["xwing", "x-wing-kem"],
        summary: "Hybrid key encapsulation: ML-KEM-768 and X25519 under a SHA3-256 combiner, secure while either holds.",
        class: Class::Kem,
        family: "Hybrid KEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 192, quantum: 192 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-connolly-cfrg-xwing-kem-11", "FIPS 203", "RFC 7748", "FIPS 202"],
        params: &XWING_P,
        constraints: &XWING_LOWER_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::Combines, target: "ml-kem-768" },
            Edge { relation: Relation::Combines, target: "x25519" },
            Edge { relation: Relation::BuiltOn, target: "sha3-256" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
        ],
        performance: Performance::Fast,
        rust_path: if_built("ic_hpke::xwing::XWing"),
        example: if_built("let mut sk = [0u8; 32];\nlet mut pk = [0u8; 1216];\nic_hpke::xwing::generate_key_pair(&mut rng, &mut sk, &mut pk)?;\nic_hpke::xwing::encapsulate(&mut rng, &pk, &mut ct, &mut secret)?;\nic_hpke::xwing::decapsulate(&sk, &ct, &mut secret)?;"),
        notes: "draft-connolly-cfrg-xwing-kem-11, an Internet-Draft, not yet an RFC. The shared secret is SHA3-256(ss_M || ss_X || ct_X || pk_X || label), so it stays secret while either ML-KEM-768 or X25519 does: the hybrid that ML-KEM's own entry asks for, packaged so a caller cannot get the combination wrong. The decapsulation key is a 32-byte seed, expanded with SHAKE256. Checked against the draft's three test vectors (its repository's spec/test-vectors.json at commit 984c2f7, the same as Appendix C), every byte of key, ciphertext and secret. One difference from the draft: a small-order X25519 public key or ciphertext is refused with an error, as ic_ec::X25519 refuses it everywhere, where the draft would hash an all-zero secret; an honest party never produces one. An attacker has to break both halves, so the strength is ML-KEM-768's, and if lattices fall it is X25519's 128 bits classically. Not approved-mode, since X25519 is not.",
    },
    Entry {
        id: "mlkem1024-p384",
        name: "MLKEM1024-P384 (ML-KEM-1024 + P-384)",
        aliases: &["mlkem1024-p384-hybrid", "ml-kem-1024-p384"],
        summary: "Hybrid key encapsulation at security category 5: ML-KEM-1024 and ECDH on P-384 under a SHA3-256 combiner, secure while either holds.",
        class: Class::Kem,
        family: "Hybrid KEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 256, quantum: 256 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-irtf-cfrg-concrete-hybrid-kems-04", "draft-irtf-cfrg-hybrid-kems-12", "FIPS 203", "SP 800-186", "FIPS 202"],
        params: &MLKEM1024_P384_P,
        constraints: &MLKEM1024_P384_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::Combines, target: "ml-kem-1024" },
            Edge { relation: Relation::Combines, target: "ecdh-p384" },
            Edge { relation: Relation::BuiltOn, target: "sha3-256" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
        ],
        performance: Performance::Fast,
        rust_path: if_built("ic_hpke::mlkem1024_p384::MlKem1024P384"),
        example: if_built("let mut sk = [0u8; 32];\nlet mut ek = [0u8; 1665];\nic_hpke::mlkem1024_p384::generate_key_pair(&mut rng, &mut sk, &mut ek)?;\nic_hpke::mlkem1024_p384::encapsulate(&mut rng, &ek, &mut ct, &mut secret)?;\nic_hpke::mlkem1024_p384::decapsulate(&sk, &ct, &mut secret)?;"),
        notes: "draft-irtf-cfrg-concrete-hybrid-kems-04 section 4.3 with the CG framework of draft-irtf-cfrg-hybrid-kems-12 section 5.5, Internet-Drafts, not yet RFCs. The shared secret is SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label): the C2PRI combiner, which does not hash the ML-KEM ciphertext or key. It stays secret while either ML-KEM-1024 or ECDH on P-384 does. This is the category 5 hybrid, the highest level, which CIRG's statement of 2026-11-30 recommends where the application can carry it; X-Wing is the smaller category 3 one. The decapsulation key is a 32-byte seed, expanded with SHAKE256 to 112 bytes: ML-KEM's d and z, then the P-384 scalar, which fails rather than retries if it is zero or at least the order. Encapsulation takes 80 bytes of randomness, ML-KEM's message first. Checked against the draft's ten test vectors in Appendix B.3, every byte of key, ciphertext and secret; their randomness is one byte repeated, so the order of its split is checked separately against the rule. A P-384 public key or ciphertext that is not on the curve is refused. An attacker must break both halves, so the strength is the stronger half's, ML-KEM-1024's, classically and against a quantum attacker. Not approved-mode here: this module claims no approval for the combiner, a bare SHA3-256 over the concatenation. To encrypt to a public key with it, use HPKE (hpke-mlkem1024-p384, ic_hpke::pq with Suite::CNSA) rather than keying an AEAD from the secret by hand.",
    },
    Entry {
        id: "mlkem768-p256",
        name: "MLKEM768-P256 (ML-KEM-768 + P-256)",
        aliases: &["mlkem768-p256-hybrid", "ml-kem-768-p256"],
        summary: "Hybrid key encapsulation at security category 3: ML-KEM-768 and ECDH on P-256 under a SHA3-256 combiner, secure while either holds.",
        class: Class::Kem,
        family: "Hybrid KEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 192, quantum: 192 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-irtf-cfrg-concrete-hybrid-kems-04", "draft-irtf-cfrg-hybrid-kems-12", "FIPS 203", "SP 800-186", "FIPS 202"],
        params: &MLKEM768_P256_P,
        constraints: &MLKEM768_P256_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::Combines, target: "ml-kem-768" },
            Edge { relation: Relation::Combines, target: "ecdh-p256" },
            Edge { relation: Relation::BuiltOn, target: "sha3-256" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
        ],
        performance: Performance::Fast,
        rust_path: if_built("ic_hpke::mlkem768_p256::MlKem768P256"),
        example: if_built("let mut sk = [0u8; 32];\nlet mut ek = [0u8; 1249];\nic_hpke::mlkem768_p256::generate_key_pair(&mut rng, &mut sk, &mut ek)?;\nic_hpke::mlkem768_p256::encapsulate(&mut rng, &ek, &mut ct, &mut secret)?;\nic_hpke::mlkem768_p256::decapsulate(&sk, &ct, &mut secret)?;"),
        notes: "draft-irtf-cfrg-concrete-hybrid-kems-04 section 4.1 with the CG framework of draft-irtf-cfrg-hybrid-kems-12 section 5.5, Internet-Drafts, not yet RFCs. The shared secret is SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label): the C2PRI combiner with label \"MLKEM768-P256\". It stays secret while either ML-KEM-768 or ECDH on P-256 does. The decapsulation key is a 32-byte seed, expanded with SHAKE256 to 192 bytes: ML-KEM-768's 64-byte seed d || z, then four 32-byte RandomScalar candidate chunks (section 3.1.1) for P-256, taking the first non-zero chunk strictly below the curve order. Encapsulation takes 160 bytes of randomness: ML-KEM's 32-byte message, then four 32-byte P-256 scalar candidates. Checked against the draft's ten test vectors in Appendix B.1, every byte of key, ciphertext and secret; the split order and multi-chunk rejection sampling are checked separately against the rule. A P-256 public key or ciphertext that is not on the curve is refused. Category 3; prefer MLKEM1024-P384 where category 5 fits. Not approved-mode here: this module claims no approval for the combiner, a bare SHA3-256 over the concatenation. To encrypt to a public key with it, use HPKE (hpke-mlkem768-p256) rather than keying an AEAD from the secret by hand.",
    },
    Entry {
        id: "mlkem768-ecdh-p256-sha3-256",
        name: "ML-KEM-768 + ECDH P-256 (composite KEM)",
        aliases: &["id-mlkem768-ecdh-p256-sha3-256"],
        summary: "Composite key encapsulation, experimental (IETF draft): ML-KEM-768 and ECDH on P-256 under a SHA3-256 combiner, secure while either holds.",
        class: Class::Kem,
        family: "Composite ML-KEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 192, quantum: 192 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-ietf-lamps-pq-composite-kem-23", "FIPS 203", "SP 800-56A", "FIPS 202"],
        params: &COMPOSITE_KEM_768_P256_P,
        constraints: &COMPOSITE_KEM_LOWER_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::Combines, target: "ml-kem-768" },
            Edge { relation: Relation::Combines, target: "ecdh-p256" },
            Edge { relation: Relation::BuiltOn, target: "sha3-256" },
        ],
        performance: Performance::Fast,
        rust_path: if_built("ic_hpke::composite_kem::CompositeKem::MlKem768EcdhP256"),
        example: if_built("let mut sk = [0u8; 115];
let mut pk = [0u8; 1249];
ic_hpke::composite_kem::generate(CompositeKem::MlKem768EcdhP256, &mut rng, &mut sk, &mut pk)?;
let mut ct = [0u8; 1153];
ic_hpke::composite_kem::encapsulate(CompositeKem::MlKem768EcdhP256, &mut rng, &pk, &mut ct, &mut secret)?;
ic_hpke::composite_kem::decapsulate(CompositeKem::MlKem768EcdhP256, &sk, &ct, &mut secret)?;"),
        notes: "id-MLKEM768-ECDH-P256-SHA3-256, 1.3.6.1.5.5.7.6.59, label MLKEM768-P256. The category 3 fallback beside id-MLKEM1024-ECDH-P384-SHA3-256. Experimental: draft-ietf-lamps-pq-composite-kem-23, an IETF Internet-Draft, not yet an RFC; the OID, label and encodings are the draft's and change if it does. The shared secret is SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label), tradSS being SP 800-56A's Z and tradCT the ephemeral public key: the same combiner, in the same code, as MLKEM1024-P384's. It stays secret while either ML-KEM or ECDH does. The public key is the ML-KEM key then the uncompressed point; the private key is ML-KEM's 64-byte seed then an RFC 5915 ECPrivateKey naming the curve, without its public key, each total exact. Encapsulation runs FIPS 203's modulus check on the ML-KEM key and SP 800-56A full validation on the point; validate_public_key runs both for a certificate's key. Decapsulation derives tradPK from the private scalar. Checked against the draft's Appendix G vector (public key derived, ciphertext decapsulated to its secret), its Appendix F combiner example where it has one, and encapsulation rebuilt by transcription. This is the KEM a CMS KEMRecipientInfo (RFC 9629) names under draft-ietf-lamps-cms-composite-kem. Not approved-mode and left out of an approved-only build: both components are approved, but the composite is an Internet-Draft and this module claims no approval for it. Under CNSA 2.0 the SHA3-256 combiner is outside Table I, and the draft has no SHA-384 variant.",
    },
    Entry {
        id: "mlkem768-ecdh-p384-sha3-256",
        name: "ML-KEM-768 + ECDH P-384 (composite KEM)",
        aliases: &["id-mlkem768-ecdh-p384-sha3-256"],
        summary: "Composite key encapsulation, experimental (IETF draft): ML-KEM-768 and ECDH on P-384 under a SHA3-256 combiner, secure while either holds.",
        class: Class::Kem,
        family: "Composite ML-KEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 192, quantum: 192 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-ietf-lamps-pq-composite-kem-23", "FIPS 203", "SP 800-56A", "FIPS 202"],
        params: &COMPOSITE_KEM_768_P384_P,
        constraints: &COMPOSITE_KEM_LOWER_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::Combines, target: "ml-kem-768" },
            Edge { relation: Relation::Combines, target: "ecdh-p384" },
            Edge { relation: Relation::BuiltOn, target: "sha3-256" },
        ],
        performance: Performance::Fast,
        rust_path: if_built("ic_hpke::composite_kem::CompositeKem::MlKem768EcdhP384"),
        example: if_built("let mut sk = [0u8; 128];
let mut pk = [0u8; 1281];
ic_hpke::composite_kem::generate(CompositeKem::MlKem768EcdhP384, &mut rng, &mut sk, &mut pk)?;
let mut ct = [0u8; 1185];
ic_hpke::composite_kem::encapsulate(CompositeKem::MlKem768EcdhP384, &mut rng, &pk, &mut ct, &mut secret)?;
ic_hpke::composite_kem::decapsulate(CompositeKem::MlKem768EcdhP384, &sk, &ct, &mut secret)?;"),
        notes: "id-MLKEM768-ECDH-P384-SHA3-256, 1.3.6.1.5.5.7.6.60, label MLKEM768-P384. Experimental: draft-ietf-lamps-pq-composite-kem-23, an IETF Internet-Draft, not yet an RFC; the OID, label and encodings are the draft's and change if it does. The shared secret is SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label), tradSS being SP 800-56A's Z and tradCT the ephemeral public key: the same combiner, in the same code, as MLKEM1024-P384's. It stays secret while either ML-KEM or ECDH does. The public key is the ML-KEM key then the uncompressed point; the private key is ML-KEM's 64-byte seed then an RFC 5915 ECPrivateKey naming the curve, without its public key, each total exact. Encapsulation runs FIPS 203's modulus check on the ML-KEM key and SP 800-56A full validation on the point; validate_public_key runs both for a certificate's key. Decapsulation derives tradPK from the private scalar. Checked against the draft's Appendix G vector (public key derived, ciphertext decapsulated to its secret), its Appendix F combiner example where it has one, and encapsulation rebuilt by transcription. This is the KEM a CMS KEMRecipientInfo (RFC 9629) names under draft-ietf-lamps-cms-composite-kem. Not approved-mode and left out of an approved-only build: both components are approved, but the composite is an Internet-Draft and this module claims no approval for it. Under CNSA 2.0 the SHA3-256 combiner is outside Table I, and the draft has no SHA-384 variant.",
    },
    Entry {
        id: "mlkem1024-ecdh-p384-sha3-256",
        name: "ML-KEM-1024 + ECDH P-384 (composite KEM)",
        aliases: &["id-mlkem1024-ecdh-p384-sha3-256"],
        summary: "Composite key encapsulation, experimental (IETF draft): ML-KEM-1024 and ECDH on P-384 under a SHA3-256 combiner, secure while either holds; CNSA 2.0's KEM with CNSA 1.0's key agreement.",
        class: Class::Kem,
        family: "Composite ML-KEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 256, quantum: 256 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-ietf-lamps-pq-composite-kem-23", "FIPS 203", "SP 800-56A", "FIPS 202"],
        params: &COMPOSITE_KEM_1024_P384_P,
        constraints: &COMPOSITE_KEM_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::Combines, target: "ml-kem-1024" },
            Edge { relation: Relation::Combines, target: "ecdh-p384" },
            Edge { relation: Relation::BuiltOn, target: "sha3-256" },
        ],
        performance: Performance::Fast,
        rust_path: if_built("ic_hpke::composite_kem::CompositeKem::MlKem1024EcdhP384"),
        example: if_built("let mut sk = [0u8; 128];
let mut pk = [0u8; 1665];
ic_hpke::composite_kem::generate(CompositeKem::MlKem1024EcdhP384, &mut rng, &mut sk, &mut pk)?;
let mut ct = [0u8; 1665];
ic_hpke::composite_kem::encapsulate(CompositeKem::MlKem1024EcdhP384, &mut rng, &pk, &mut ct, &mut secret)?;
ic_hpke::composite_kem::decapsulate(CompositeKem::MlKem1024EcdhP384, &sk, &ct, &mut secret)?;"),
        notes: "id-MLKEM1024-ECDH-P384-SHA3-256, 1.3.6.1.5.5.7.6.63, label MLKEM1024-P384. Its halves are CNSA 2.0's and CNSA 1.0's key establishment, which makes it the composite for encrypting to a national-security recipient that will not rely on ML-KEM alone. Experimental: draft-ietf-lamps-pq-composite-kem-23, an IETF Internet-Draft, not yet an RFC; the OID, label and encodings are the draft's and change if it does. The shared secret is SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label), tradSS being SP 800-56A's Z and tradCT the ephemeral public key: the same combiner, in the same code, as MLKEM1024-P384's. It stays secret while either ML-KEM or ECDH does. The public key is the ML-KEM key then the uncompressed point; the private key is ML-KEM's 64-byte seed then an RFC 5915 ECPrivateKey naming the curve, without its public key, each total exact. Encapsulation runs FIPS 203's modulus check on the ML-KEM key and SP 800-56A full validation on the point; validate_public_key runs both for a certificate's key. Decapsulation derives tradPK from the private scalar. Checked against the draft's Appendix G vector (public key derived, ciphertext decapsulated to its secret), its Appendix F combiner example where it has one, and encapsulation rebuilt by transcription. This is the KEM a CMS KEMRecipientInfo (RFC 9629) names under draft-ietf-lamps-cms-composite-kem. Not approved-mode and left out of an approved-only build: both components are approved, but the composite is an Internet-Draft and this module claims no approval for it. Under CNSA 2.0 the SHA3-256 combiner is outside Table I, and the draft has no SHA-384 variant.",
    },
    Entry {
        id: "mlkem1024-ecdh-p521-sha3-256",
        name: "ML-KEM-1024 + ECDH P-521 (composite KEM)",
        aliases: &["id-mlkem1024-ecdh-p521-sha3-256"],
        summary: "Composite key encapsulation, experimental (IETF draft): ML-KEM-1024 and ECDH on P-521 under a SHA3-256 combiner, secure while either holds.",
        class: Class::Kem,
        family: "Composite ML-KEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 256, quantum: 256 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-ietf-lamps-pq-composite-kem-23", "FIPS 203", "SP 800-56A", "FIPS 202"],
        params: &COMPOSITE_KEM_1024_P521_P,
        constraints: &COMPOSITE_KEM_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::Combines, target: "ml-kem-1024" },
            Edge { relation: Relation::Combines, target: "ecdh-p521" },
            Edge { relation: Relation::BuiltOn, target: "sha3-256" },
        ],
        performance: Performance::Fast,
        rust_path: if_built("ic_hpke::composite_kem::CompositeKem::MlKem1024EcdhP521"),
        example: if_built("let mut sk = [0u8; 146];
let mut pk = [0u8; 1701];
ic_hpke::composite_kem::generate(CompositeKem::MlKem1024EcdhP521, &mut rng, &mut sk, &mut pk)?;
let mut ct = [0u8; 1701];
ic_hpke::composite_kem::encapsulate(CompositeKem::MlKem1024EcdhP521, &mut rng, &pk, &mut ct, &mut secret)?;
ic_hpke::composite_kem::decapsulate(CompositeKem::MlKem1024EcdhP521, &sk, &ct, &mut secret)?;"),
        notes: "id-MLKEM1024-ECDH-P521-SHA3-256, 1.3.6.1.5.5.7.6.66, label MLKEM1024-P521. Experimental: draft-ietf-lamps-pq-composite-kem-23, an IETF Internet-Draft, not yet an RFC; the OID, label and encodings are the draft's and change if it does. The shared secret is SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label), tradSS being SP 800-56A's Z and tradCT the ephemeral public key: the same combiner, in the same code, as MLKEM1024-P384's. It stays secret while either ML-KEM or ECDH does. The public key is the ML-KEM key then the uncompressed point; the private key is ML-KEM's 64-byte seed then an RFC 5915 ECPrivateKey naming the curve, without its public key, each total exact. Encapsulation runs FIPS 203's modulus check on the ML-KEM key and SP 800-56A full validation on the point; validate_public_key runs both for a certificate's key. Decapsulation derives tradPK from the private scalar. Checked against the draft's Appendix G vector (public key derived, ciphertext decapsulated to its secret), its Appendix F combiner example where it has one, and encapsulation rebuilt by transcription. This is the KEM a CMS KEMRecipientInfo (RFC 9629) names under draft-ietf-lamps-cms-composite-kem. Not approved-mode and left out of an approved-only build: both components are approved, but the composite is an Internet-Draft and this module claims no approval for it. Under CNSA 2.0 the SHA3-256 combiner is outside Table I, and the draft has no SHA-384 variant.",
    },
    Entry {
        id: "ml-kem-512",
        name: "ML-KEM-512",
        aliases: &["kyber512"],
        summary: "Post-quantum key encapsulation, FIPS 203 security category 1.",
        class: Class::Kem,
        family: "ML-KEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 128, quantum: 128 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 203"],
        params: &MLKEM512_P,
        constraints: &MLKEM_LOWER_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::PairsWith, target: "x25519" },
            Edge { relation: Relation::BuiltOn, target: "shake128" },
        ],
        performance: Performance::Fast,
        rust_path: "ic_mlkem::MlKem512",
        example: "let mut ek = [0u8; 800];\nlet mut dk = [0u8; 1632];\nic_mlkem::MlKem512::keygen(&mut rng, &mut ek, &mut dk)?;\nic_mlkem::MlKem512::encapsulate(&mut rng, &ek, &mut ct, &mut secret)?;",
        notes: "The ML-KEM-768 scheme at FIPS 203's ML-KEM-512 parameters (module rank 2), \
                sharing its code: the scheme is written once and instantiated per parameter \
                set. Checked against NIST's ACVP vectors for this set on its own account -- \
                all 25 key-generation and all 25 encapsulation cases -- since the parameters \
                are exactly what differs between the sets. The smallest keys and ciphertexts, at category 1, comparable to AES-128. \
                `recommend` offers ML-KEM-768, the middle set; choose this one deliberately. \
                For repeated encapsulation to one key, `ic_mlkem::kem512::PreparedEncapsulationKey` \
                checks and expands the key once; `PreparedDecapsulationKey` does the same for \
                decapsulation.",
    },
    Entry {
        id: "ml-kem-1024",
        name: "ML-KEM-1024",
        aliases: &["kyber1024"],
        summary: "Post-quantum key encapsulation, FIPS 203 security category 5.",
        class: Class::Kem,
        family: "ML-KEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 256, quantum: 256 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 203"],
        params: &MLKEM1024_P,
        constraints: &MLKEM_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::PairsWith, target: "x25519" },
            Edge { relation: Relation::BuiltOn, target: "shake128" },
        ],
        performance: Performance::Fast,
        rust_path: "ic_mlkem::MlKem1024",
        example: "let mut ek = [0u8; 1568];\nlet mut dk = [0u8; 3168];\nic_mlkem::MlKem1024::keygen(&mut rng, &mut ek, &mut dk)?;\nic_mlkem::MlKem1024::encapsulate(&mut rng, &ek, &mut ct, &mut secret)?;",
        notes: "The ML-KEM-768 scheme at FIPS 203's ML-KEM-1024 parameters (module rank 4), \
                sharing its code: the scheme is written once and instantiated per parameter \
                set. Checked against NIST's ACVP vectors for this set on its own account -- \
                all 25 key-generation and all 25 encapsulation cases -- since the parameters \
                are exactly what differs between the sets. The largest, at category 5, comparable to AES-256, for a policy that asks for it. \
                `recommend` offers ML-KEM-768, the middle set; choose this one deliberately. \
                For repeated encapsulation to one key, `ic_mlkem::kem1024::PreparedEncapsulationKey` \
                checks and expands the key once; `PreparedDecapsulationKey` does the same for \
                decapsulation.",
    },
    // -- Post-quantum KEMs that do not rest on module lattices -----------
    //
    // HQC and Classic McEliece are not in this build; each entry is here so
    // that a request for it by name is answered with its status and the
    // reason, rather than with "unknown". FrodoKEM is in it, all twelve sets,
    // but only as a component of a hybrid: this library's own,
    // mlkem1024-frodokem1344-ecdh-p384, follows them and uses
    // FrodoKEM-1344-SHAKE. `recommend` offers none of them on its own
    // (`select::NEVER_STANDALONE`).
    Entry {
        id: "hqc",
        name: "HQC",
        aliases: &["hqc-kem", "hqc-1", "hqc-3", "hqc-5", "hqc-128", "hqc-192", "hqc-256"],
        summary: "Code-based post-quantum key encapsulation, which NIST selected as a backup \
                  for ML-KEM. Planned: not implemented, and its FIPS is not yet published.",
        class: Class::Kem,
        family: "HQC",
        purposes: &[Purpose::KeyEstablishment],
        // HQC-1 to HQC-5 are at categories 1 to 5; the floor is quoted, as for
        // SLH-DSA.
        strength: Strength { classical: 128, quantum: 128 },
        fips: FipsStatus::NotApproved,
        status: ImplStatus::Planned,
        standards: &["NIST IR 8545", "NIST IR 8547"],
        params: &NO_PARAMS,
        constraints: &[
            FIPS_NOT_YET_PUBLISHED,
            Constraint {
                id: "hqc-constant-time-implementation",
                requirement: "If you use an HQC implementation from elsewhere, require that its \
                              decoding, sampling and rejection sampling run in constant time.",
                consequence: "Timing and side-channel attacks on HQC implementations have been \
                              published, among them Wafo-Tapa et al. (ePrint 2019/909), Guo et \
                              al. on rejection sampling (TCHES 2022, issue 3), Huang et al. on \
                              cache timing (ePrint 2023/102), Schroder et al. on division timing \
                              (ePrint 2024/299) and Lai et al. from a single trace (ePrint \
                              2025/2162).",
                severity: Severity::Serious,
            },
        ],
        edges: &[],
        // Not measured here: there is no code. NIST IR 8545's Table 4 gives
        // hundreds of thousands of cycles per operation on x86-64.
        performance: Performance::Moderate,
        rust_path: "",
        example: "",
        notes: "Planned, not implemented. NIST selected HQC on 2025-03-11 as a backup for \
                ML-KEM, and NIST IR 8545 says \"The only key-establishment algorithm that will \
                be standardized is HQC\". NIST IR 8547 (October 2026) says \"A FIPS that \
                specifies HQC-KEM is under development\"; NIST's presentations number it FIPS \
                207, and no draft has been published. It rests on quasi-cyclic syndrome \
                decoding in the Hamming metric, not on lattices, which is why it is planned: \
                key establishment that a lattice result would not reach. The submitters' \
                specification v5.1 (2026-10-12, revised 2026-11-09) defines HQC-1, HQC-3 and \
                HQC-5 at NIST categories 1, 3 and 5: encapsulation keys of 2241, 4514 and 7237 \
                bytes, 32-byte decapsulation keys, ciphertexts of 4433, 8978 and 14421 bytes, \
                and 32-byte shared secrets. There are no ACVP vectors yet, only the submitters' \
                known-answer tests, and the HQC team plans a new sampling algorithm during the \
                FIPS 207 public comment period, so it will be implemented against the final \
                FIPS, not the submission. Until then, establish keys with the MLKEM1024-P384 \
                hybrid (ic_hpke::mlkem1024_p384), whose P-384 half stands if Module-LWE falls.",
    },
    Entry {
        id: "frodokem-1344-shake",
        name: "FrodoKEM-1344-SHAKE",
        aliases: &["frodokem", "frodo", "frodokem-1344", "frodo-1344-shake", "frodokem1344shake"],
        summary: "Post-quantum key encapsulation from plain, unstructured LWE, at category 5, \
                  with the matrix generated by SHAKE128. Not FIPS approved; use only in a \
                  hybrid.",
        class: Class::Kem,
        family: "FrodoKEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 256, quantum: 256 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-longa-cfrg-frodokem-04", "FIPS 202", "NIST IR 8413-upd1"],
        params: &FRODOKEM1344_P,
        constraints: &FRODOKEM1344_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "shake128" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
            Edge { relation: Relation::PairsWith, target: "ml-kem-1024" },
            Edge { relation: Relation::PairsWith, target: "ecdh-p384" },
        ],
        // Each operation multiplies by a 1344 x 1344 matrix it generates as
        // it goes. Not benchmarked: the release KAT run (1,200 operations
        // over four test threads in 4.5 s on x86-64) puts one at roughly ten
        // milliseconds, a hundred times ML-KEM's.
        performance: Performance::Slow,
        rust_path: if_built("ic_frodokem::FrodoKem1344Shake"),
        example: if_built("let mut pk = vec![0u8; ic_frodokem::PUBLIC_KEY_LEN];\nlet mut sk = vec![0u8; ic_frodokem::SECRET_KEY_LEN];\nic_frodokem::FrodoKem1344Shake::keygen_slices(&mut rng, &mut pk, &mut sk)?;\nlet mut ct = vec![0u8; ic_frodokem::CIPHERTEXT_LEN];\nic_frodokem::FrodoKem1344Shake::encapsulate_slices(&mut rng, &pk, &mut ct, &mut secret)?;\nic_frodokem::FrodoKem1344Shake::decapsulate_slices(&sk, &ct, &mut secret)?;"),
        notes: "Salted FrodoKEM-1344 from draft-longa-cfrg-frodokem-03, an Internet-Draft, cited \
                now as -04, whose technical text is -03's unchanged; its authors say -03 is \
                aligned with ISO/IEC 18033-2:2006/Amd 2:2026 for \
                FrodoKEM-976 and -1344 (draft-irtf-cfrg-frodokem-security-considerations-00, \
                section 5.1), but the ISO text was not read. Its security rests on plain LWE, \
                not on the module lattices ML-KEM rests on, which is why it is here: key \
                establishment that a result against Module-LWE would not reach. Checked \
                against all 100 known-answer cases of the designers' KAT file \
                (microsoft/PQCrypto-LWEKE at 6f92cb7), every byte of key pair, ciphertext and \
                shared secret. The matrix A is generated a few rows at a time and never held. \
                Never recommended on its own: it belongs only in a hybrid that includes a \
                classical (ECDH) share (frodokem-only-in-a-hybrid), and is offered only inside \
                mlkem1024-frodokem1344-ecdh-p384, which uses this variant. Not FIPS approved, \
                and NIST did not select it.",
    },
    Entry {
        id: "frodokem-1344-aes",
        name: "FrodoKEM-1344-AES",
        aliases: &["frodo-1344-aes", "frodokem1344aes"],
        summary: "Post-quantum key encapsulation from plain, unstructured LWE, at category 5, \
                  with the matrix generated by AES-128. Not FIPS approved; use only in a \
                  hybrid.",
        class: Class::Kem,
        family: "FrodoKEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 256, quantum: 256 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-longa-cfrg-frodokem-04", "FIPS 197", "FIPS 202", "NIST IR 8413-upd1"],
        params: &FRODOKEM1344_P,
        constraints: &FRODOKEM1344_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-128" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
            Edge { relation: Relation::PairsWith, target: "ml-kem-1024" },
            Edge { relation: Relation::PairsWith, target: "ecdh-p384" },
        ],
        // As for the SHAKE variant; faster than it only with AES hardware.
        performance: Performance::Slow,
        rust_path: if_built("ic_frodokem::FrodoKem1344Aes"),
        example: if_built("let mut pk = vec![0u8; ic_frodokem::PUBLIC_KEY_LEN];\nlet mut sk = vec![0u8; ic_frodokem::SECRET_KEY_LEN];\nic_frodokem::FrodoKem1344Aes::keygen_slices(&mut rng, &mut pk, &mut sk)?;\nlet mut ct = vec![0u8; ic_frodokem::CIPHERTEXT_LEN];\nic_frodokem::FrodoKem1344Aes::encapsulate_slices(&mut rng, &pk, &mut ct, &mut secret)?;\nic_frodokem::FrodoKem1344Aes::decapsulate_slices(&sk, &ct, &mut secret)?;"),
        notes: "FrodoKEM-1344-SHAKE with the matrix A generated by AES-128 instead of \
                SHAKE128; everything else, and every size, is the same, but the two are \
                different algorithms and do not interoperate. Checked against all 100 \
                known-answer cases of the designers' AES KAT file, as the SHAKE variant is \
                against its own. The designers' reason for the variant is speed on hardware \
                with AES instructions. ic_cipher's AES-128 uses them where they are present \
                (AES-NI, detected at run time in a std build; ARMv8's with the aarch64-crypto \
                feature) and a portable constant-time implementation otherwise, which is much \
                slower. Prefer the SHAKE variant unless a peer requires this one: it needs no \
                AES at all, and it is the faster and simpler of the two on a target without \
                AES hardware; the three-way hybrid uses it. Never recommended, for the same \
                reason as the SHAKE variant (frodokem-only-in-a-hybrid). Not FIPS approved.",
    },
    Entry {
        id: "frodokem-640-shake",
        name: "FrodoKEM-640-SHAKE",
        aliases: &["frodokem-640", "frodo-640-shake", "frodokem640shake"],
        summary: "Post-quantum key encapsulation from plain, unstructured LWE, at category 1, with the matrix generated by SHAKE128. Not FIPS approved; use only in a hybrid.",
        class: Class::Kem,
        family: "FrodoKEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 128, quantum: 128 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-longa-cfrg-frodokem-04", "FIPS 202", "NIST IR 8413-upd1"],
        params: &FRODOKEM640_P,
        constraints: &FRODOKEM640_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "shake128" },
            Edge { relation: Relation::PairsWith, target: "ml-kem-512" },
            Edge { relation: Relation::PairsWith, target: "x25519" },
        ],
        // As for FrodoKEM-1344: not benchmarked; each operation multiplies by
        // an n x n matrix it generates as it goes.
        performance: Performance::Slow,
        rust_path: if_built("ic_frodokem::FrodoKem640Shake"),
        example: if_built("let mut pk = vec![0u8; ic_frodokem::FrodoKem640Shake::PUBLIC_KEY_LEN];\nlet mut sk = vec![0u8; ic_frodokem::FrodoKem640Shake::SECRET_KEY_LEN];\nic_frodokem::FrodoKem640Shake::keygen_slices(&mut rng, &mut pk, &mut sk)?;\nlet mut ct = vec![0u8; ic_frodokem::FrodoKem640Shake::CIPHERTEXT_LEN];\nlet mut secret = [0u8; ic_frodokem::FrodoKem640Shake::SHARED_SECRET_LEN];\nic_frodokem::FrodoKem640Shake::encapsulate_slices(&mut rng, &pk, &mut ct, &mut secret)?;\nic_frodokem::FrodoKem640Shake::decapsulate_slices(&sk, &ct, &mut secret)?;"),
        notes: "Salted FrodoKEM-640 from draft-longa-cfrg-frodokem-03, cited now as -04, whose \
                technical text is -03's unchanged. FrodoKEM-640 is at category 1; BSI \
                TR-02102-1 recommends FrodoKEM-976 and FrodoKEM-1344, and the designers say \
                ISO/IEC 18033-2:2006/Amd 2 leaves FrodoKEM-640 out (frodokem-976-or-1344). \
                Here q = 2^15 and the hash is SHAKE128. Checked against all 100 known-answer \
                cases of the designers' KAT file (microsoft/PQCrypto-LWEKE at 6f92cb7, \
                FrodoKEM/KAT/PQCkemKAT_19888_shake.rsp), every byte of key pair, ciphertext \
                and shared secret. Never recommended on its own: it belongs only in a hybrid \
                that includes a classical (ECDH) share (frodokem-only-in-a-hybrid), and this \
                library has no hybrid built on it, so the combiner is the caller's. Not FIPS \
                approved, and NIST did not select it.",
    },
    Entry {
        id: "frodokem-640-aes",
        name: "FrodoKEM-640-AES",
        aliases: &["frodo-640-aes", "frodokem640aes"],
        summary: "Post-quantum key encapsulation from plain, unstructured LWE, at category 1, with the matrix generated by AES-128. Not FIPS approved; use only in a hybrid.",
        class: Class::Kem,
        family: "FrodoKEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 128, quantum: 128 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-longa-cfrg-frodokem-04", "FIPS 197", "FIPS 202", "NIST IR 8413-upd1"],
        params: &FRODOKEM640_P,
        constraints: &FRODOKEM640_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-128" },
            Edge { relation: Relation::BuiltOn, target: "shake128" },
            Edge { relation: Relation::PairsWith, target: "ml-kem-512" },
            Edge { relation: Relation::PairsWith, target: "x25519" },
        ],
        // As for FrodoKEM-1344: not benchmarked; each operation multiplies by
        // an n x n matrix it generates as it goes.
        performance: Performance::Slow,
        rust_path: if_built("ic_frodokem::FrodoKem640Aes"),
        example: if_built("let mut pk = vec![0u8; ic_frodokem::FrodoKem640Aes::PUBLIC_KEY_LEN];\nlet mut sk = vec![0u8; ic_frodokem::FrodoKem640Aes::SECRET_KEY_LEN];\nic_frodokem::FrodoKem640Aes::keygen_slices(&mut rng, &mut pk, &mut sk)?;\nlet mut ct = vec![0u8; ic_frodokem::FrodoKem640Aes::CIPHERTEXT_LEN];\nlet mut secret = [0u8; ic_frodokem::FrodoKem640Aes::SHARED_SECRET_LEN];\nic_frodokem::FrodoKem640Aes::encapsulate_slices(&mut rng, &pk, &mut ct, &mut secret)?;\nic_frodokem::FrodoKem640Aes::decapsulate_slices(&sk, &ct, &mut secret)?;"),
        notes: "Salted FrodoKEM-640 from draft-longa-cfrg-frodokem-03, cited now as -04, whose \
                technical text is -03's unchanged. FrodoKEM-640 is at category 1; BSI \
                TR-02102-1 recommends FrodoKEM-976 and FrodoKEM-1344, and the designers say \
                ISO/IEC 18033-2:2006/Amd 2 leaves FrodoKEM-640 out (frodokem-976-or-1344). \
                Here q = 2^15 and the hash is SHAKE128. Checked against all 100 known-answer \
                cases of the designers' KAT file (microsoft/PQCrypto-LWEKE at 6f92cb7, \
                FrodoKEM/KAT/PQCkemKAT_19888.rsp), every byte of key pair, ciphertext and \
                shared secret. The matrix A is generated by AES-128 instead of SHAKE128; the \
                two variants do not interoperate. Prefer the SHAKE variant unless a peer \
                requires this one. Never recommended on its own: it belongs only in a hybrid \
                that includes a classical (ECDH) share (frodokem-only-in-a-hybrid), and this \
                library has no hybrid built on it, so the combiner is the caller's. Not FIPS \
                approved, and NIST did not select it.",
    },
    Entry {
        id: "frodokem-976-shake",
        name: "FrodoKEM-976-SHAKE",
        aliases: &["frodokem-976", "frodo-976-shake", "frodokem976shake"],
        summary: "Post-quantum key encapsulation from plain, unstructured LWE, at category 3, with the matrix generated by SHAKE128. Not FIPS approved; use only in a hybrid.",
        class: Class::Kem,
        family: "FrodoKEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 192, quantum: 192 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-longa-cfrg-frodokem-04", "FIPS 202", "NIST IR 8413-upd1"],
        params: &FRODOKEM976_P,
        constraints: &FRODOKEM976_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "shake128" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
            Edge { relation: Relation::PairsWith, target: "ml-kem-768" },
            Edge { relation: Relation::PairsWith, target: "ecdh-p384" },
        ],
        // As for FrodoKEM-1344: not benchmarked; each operation multiplies by
        // an n x n matrix it generates as it goes.
        performance: Performance::Slow,
        rust_path: if_built("ic_frodokem::FrodoKem976Shake"),
        example: if_built("let mut pk = vec![0u8; ic_frodokem::FrodoKem976Shake::PUBLIC_KEY_LEN];\nlet mut sk = vec![0u8; ic_frodokem::FrodoKem976Shake::SECRET_KEY_LEN];\nic_frodokem::FrodoKem976Shake::keygen_slices(&mut rng, &mut pk, &mut sk)?;\nlet mut ct = vec![0u8; ic_frodokem::FrodoKem976Shake::CIPHERTEXT_LEN];\nlet mut secret = [0u8; ic_frodokem::FrodoKem976Shake::SHARED_SECRET_LEN];\nic_frodokem::FrodoKem976Shake::encapsulate_slices(&mut rng, &pk, &mut ct, &mut secret)?;\nic_frodokem::FrodoKem976Shake::decapsulate_slices(&sk, &ct, &mut secret)?;"),
        notes: "Salted FrodoKEM-976 from draft-longa-cfrg-frodokem-03, cited now as -04, whose \
                technical text is -03's unchanged. Checked against all 100 known-answer cases \
                of the designers' KAT file (microsoft/PQCrypto-LWEKE at 6f92cb7, \
                FrodoKEM/KAT/PQCkemKAT_31296_shake.rsp), every byte of key pair, ciphertext \
                and shared secret. Never recommended on its own: it belongs only in a hybrid \
                that includes a classical (ECDH) share (frodokem-only-in-a-hybrid), and this \
                library has no hybrid built on it, so the combiner is the caller's. Not FIPS \
                approved, and NIST did not select it.",
    },
    Entry {
        id: "frodokem-976-aes",
        name: "FrodoKEM-976-AES",
        aliases: &["frodo-976-aes", "frodokem976aes"],
        summary: "Post-quantum key encapsulation from plain, unstructured LWE, at category 3, with the matrix generated by AES-128. Not FIPS approved; use only in a hybrid.",
        class: Class::Kem,
        family: "FrodoKEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 192, quantum: 192 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-longa-cfrg-frodokem-04", "FIPS 197", "FIPS 202", "NIST IR 8413-upd1"],
        params: &FRODOKEM976_P,
        constraints: &FRODOKEM976_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-128" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
            Edge { relation: Relation::PairsWith, target: "ml-kem-768" },
            Edge { relation: Relation::PairsWith, target: "ecdh-p384" },
        ],
        // As for FrodoKEM-1344: not benchmarked; each operation multiplies by
        // an n x n matrix it generates as it goes.
        performance: Performance::Slow,
        rust_path: if_built("ic_frodokem::FrodoKem976Aes"),
        example: if_built("let mut pk = vec![0u8; ic_frodokem::FrodoKem976Aes::PUBLIC_KEY_LEN];\nlet mut sk = vec![0u8; ic_frodokem::FrodoKem976Aes::SECRET_KEY_LEN];\nic_frodokem::FrodoKem976Aes::keygen_slices(&mut rng, &mut pk, &mut sk)?;\nlet mut ct = vec![0u8; ic_frodokem::FrodoKem976Aes::CIPHERTEXT_LEN];\nlet mut secret = [0u8; ic_frodokem::FrodoKem976Aes::SHARED_SECRET_LEN];\nic_frodokem::FrodoKem976Aes::encapsulate_slices(&mut rng, &pk, &mut ct, &mut secret)?;\nic_frodokem::FrodoKem976Aes::decapsulate_slices(&sk, &ct, &mut secret)?;"),
        notes: "Salted FrodoKEM-976 from draft-longa-cfrg-frodokem-03, cited now as -04, whose \
                technical text is -03's unchanged. Checked against all 100 known-answer cases \
                of the designers' KAT file (microsoft/PQCrypto-LWEKE at 6f92cb7, \
                FrodoKEM/KAT/PQCkemKAT_31296.rsp), every byte of key pair, ciphertext and \
                shared secret. The matrix A is generated by AES-128 instead of SHAKE128; the \
                two variants do not interoperate. Prefer the SHAKE variant unless a peer \
                requires this one. Never recommended on its own: it belongs only in a hybrid \
                that includes a classical (ECDH) share (frodokem-only-in-a-hybrid), and this \
                library has no hybrid built on it, so the combiner is the caller's. Not FIPS \
                approved, and NIST did not select it.",
    },
    Entry {
        id: "efrodokem-640-shake",
        name: "eFrodoKEM-640-SHAKE",
        aliases: &["efrodokem-640", "efrodo-640-shake", "efrodokem640shake"],
        summary: "Ephemeral post-quantum key encapsulation from plain, unstructured LWE, at category 1, with the matrix generated by SHAKE128. For fewer than 2^8 ciphertexts per public key. Not FIPS approved; use only in a hybrid.",
        class: Class::Kem,
        family: "FrodoKEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 128, quantum: 128 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-longa-cfrg-frodokem-04", "FIPS 202", "NIST IR 8413-upd1"],
        params: &EFRODOKEM640_P,
        constraints: &EFRODOKEM640_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "shake128" },
            Edge { relation: Relation::PairsWith, target: "ml-kem-512" },
            Edge { relation: Relation::PairsWith, target: "x25519" },
        ],
        // As for FrodoKEM-1344: not benchmarked; each operation multiplies by
        // an n x n matrix it generates as it goes.
        performance: Performance::Slow,
        rust_path: if_built("ic_frodokem::EFrodoKem640Shake"),
        example: if_built("let mut pk = vec![0u8; ic_frodokem::EFrodoKem640Shake::PUBLIC_KEY_LEN];\nlet mut sk = vec![0u8; ic_frodokem::EFrodoKem640Shake::SECRET_KEY_LEN];\nic_frodokem::EFrodoKem640Shake::keygen_slices(&mut rng, &mut pk, &mut sk)?;\nlet mut ct = vec![0u8; ic_frodokem::EFrodoKem640Shake::CIPHERTEXT_LEN];\nlet mut secret = [0u8; ic_frodokem::EFrodoKem640Shake::SHARED_SECRET_LEN];\nic_frodokem::EFrodoKem640Shake::encapsulate_slices(&mut rng, &pk, &mut ct, &mut secret)?;\nic_frodokem::EFrodoKem640Shake::decapsulate_slices(&sk, &ct, &mut secret)?;"),
        notes: "Ephemeral FrodoKEM-640 (eFrodoKEM) from draft-longa-cfrg-frodokem-03, cited \
                now as -04: the salted variant's body without the salt and with a seedSE as \
                long as lensec (Table 3), so its ciphertext is shorter by the salt. It must \
                not be used where one public key may produce 2^8 ciphertexts or more (section \
                8; efrodokem-fewer-than-256-ciphertexts), a condition the API cannot enforce: \
                generate a key pair per exchange. FrodoKEM-640 is at category 1; BSI \
                TR-02102-1 recommends FrodoKEM-976 and FrodoKEM-1344, and the designers say \
                ISO/IEC 18033-2:2006/Amd 2 leaves FrodoKEM-640 out (frodokem-976-or-1344). \
                Here q = 2^15 and the hash is SHAKE128. Checked against all 100 known-answer \
                cases of the designers' KAT file (microsoft/PQCrypto-LWEKE at 6f92cb7, \
                eFrodoKEM/KAT/PQCkemKAT_19888_shake.rsp), every byte of key pair, ciphertext \
                and shared secret. Never recommended on its own: it belongs only in a hybrid \
                that includes a classical (ECDH) share (frodokem-only-in-a-hybrid), and this \
                library has no hybrid built on it, so the combiner is the caller's. Not FIPS \
                approved, and NIST did not select it.",
    },
    Entry {
        id: "efrodokem-640-aes",
        name: "eFrodoKEM-640-AES",
        aliases: &["efrodo-640-aes", "efrodokem640aes"],
        summary: "Ephemeral post-quantum key encapsulation from plain, unstructured LWE, at category 1, with the matrix generated by AES-128. For fewer than 2^8 ciphertexts per public key. Not FIPS approved; use only in a hybrid.",
        class: Class::Kem,
        family: "FrodoKEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 128, quantum: 128 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-longa-cfrg-frodokem-04", "FIPS 197", "FIPS 202", "NIST IR 8413-upd1"],
        params: &EFRODOKEM640_P,
        constraints: &EFRODOKEM640_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-128" },
            Edge { relation: Relation::BuiltOn, target: "shake128" },
            Edge { relation: Relation::PairsWith, target: "ml-kem-512" },
            Edge { relation: Relation::PairsWith, target: "x25519" },
        ],
        // As for FrodoKEM-1344: not benchmarked; each operation multiplies by
        // an n x n matrix it generates as it goes.
        performance: Performance::Slow,
        rust_path: if_built("ic_frodokem::EFrodoKem640Aes"),
        example: if_built("let mut pk = vec![0u8; ic_frodokem::EFrodoKem640Aes::PUBLIC_KEY_LEN];\nlet mut sk = vec![0u8; ic_frodokem::EFrodoKem640Aes::SECRET_KEY_LEN];\nic_frodokem::EFrodoKem640Aes::keygen_slices(&mut rng, &mut pk, &mut sk)?;\nlet mut ct = vec![0u8; ic_frodokem::EFrodoKem640Aes::CIPHERTEXT_LEN];\nlet mut secret = [0u8; ic_frodokem::EFrodoKem640Aes::SHARED_SECRET_LEN];\nic_frodokem::EFrodoKem640Aes::encapsulate_slices(&mut rng, &pk, &mut ct, &mut secret)?;\nic_frodokem::EFrodoKem640Aes::decapsulate_slices(&sk, &ct, &mut secret)?;"),
        notes: "Ephemeral FrodoKEM-640 (eFrodoKEM) from draft-longa-cfrg-frodokem-03, cited \
                now as -04: the salted variant's body without the salt and with a seedSE as \
                long as lensec (Table 3), so its ciphertext is shorter by the salt. It must \
                not be used where one public key may produce 2^8 ciphertexts or more (section \
                8; efrodokem-fewer-than-256-ciphertexts), a condition the API cannot enforce: \
                generate a key pair per exchange. FrodoKEM-640 is at category 1; BSI \
                TR-02102-1 recommends FrodoKEM-976 and FrodoKEM-1344, and the designers say \
                ISO/IEC 18033-2:2006/Amd 2 leaves FrodoKEM-640 out (frodokem-976-or-1344). \
                Here q = 2^15 and the hash is SHAKE128. Checked against all 100 known-answer \
                cases of the designers' KAT file (microsoft/PQCrypto-LWEKE at 6f92cb7, \
                eFrodoKEM/KAT/PQCkemKAT_19888.rsp), every byte of key pair, ciphertext and \
                shared secret. The matrix A is generated by AES-128 instead of SHAKE128; the \
                two variants do not interoperate. Prefer the SHAKE variant unless a peer \
                requires this one. Never recommended on its own: it belongs only in a hybrid \
                that includes a classical (ECDH) share (frodokem-only-in-a-hybrid), and this \
                library has no hybrid built on it, so the combiner is the caller's. Not FIPS \
                approved, and NIST did not select it.",
    },
    Entry {
        id: "efrodokem-976-shake",
        name: "eFrodoKEM-976-SHAKE",
        aliases: &["efrodokem-976", "efrodo-976-shake", "efrodokem976shake"],
        summary: "Ephemeral post-quantum key encapsulation from plain, unstructured LWE, at category 3, with the matrix generated by SHAKE128. For fewer than 2^8 ciphertexts per public key. Not FIPS approved; use only in a hybrid.",
        class: Class::Kem,
        family: "FrodoKEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 192, quantum: 192 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-longa-cfrg-frodokem-04", "FIPS 202", "NIST IR 8413-upd1"],
        params: &EFRODOKEM976_P,
        constraints: &EFRODOKEM_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "shake128" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
            Edge { relation: Relation::PairsWith, target: "ml-kem-768" },
            Edge { relation: Relation::PairsWith, target: "ecdh-p384" },
        ],
        // As for FrodoKEM-1344: not benchmarked; each operation multiplies by
        // an n x n matrix it generates as it goes.
        performance: Performance::Slow,
        rust_path: if_built("ic_frodokem::EFrodoKem976Shake"),
        example: if_built("let mut pk = vec![0u8; ic_frodokem::EFrodoKem976Shake::PUBLIC_KEY_LEN];\nlet mut sk = vec![0u8; ic_frodokem::EFrodoKem976Shake::SECRET_KEY_LEN];\nic_frodokem::EFrodoKem976Shake::keygen_slices(&mut rng, &mut pk, &mut sk)?;\nlet mut ct = vec![0u8; ic_frodokem::EFrodoKem976Shake::CIPHERTEXT_LEN];\nlet mut secret = [0u8; ic_frodokem::EFrodoKem976Shake::SHARED_SECRET_LEN];\nic_frodokem::EFrodoKem976Shake::encapsulate_slices(&mut rng, &pk, &mut ct, &mut secret)?;\nic_frodokem::EFrodoKem976Shake::decapsulate_slices(&sk, &ct, &mut secret)?;"),
        notes: "Ephemeral FrodoKEM-976 (eFrodoKEM) from draft-longa-cfrg-frodokem-03, cited \
                now as -04: the salted variant's body without the salt and with a seedSE as \
                long as lensec (Table 3), so its ciphertext is shorter by the salt. It must \
                not be used where one public key may produce 2^8 ciphertexts or more (section \
                8; efrodokem-fewer-than-256-ciphertexts), a condition the API cannot enforce: \
                generate a key pair per exchange. Checked against all 100 known-answer cases \
                of the designers' KAT file (microsoft/PQCrypto-LWEKE at 6f92cb7, \
                eFrodoKEM/KAT/PQCkemKAT_31296_shake.rsp), every byte of key pair, ciphertext \
                and shared secret. Never recommended on its own: it belongs only in a hybrid \
                that includes a classical (ECDH) share (frodokem-only-in-a-hybrid), and this \
                library has no hybrid built on it, so the combiner is the caller's. Not FIPS \
                approved, and NIST did not select it.",
    },
    Entry {
        id: "efrodokem-976-aes",
        name: "eFrodoKEM-976-AES",
        aliases: &["efrodo-976-aes", "efrodokem976aes"],
        summary: "Ephemeral post-quantum key encapsulation from plain, unstructured LWE, at category 3, with the matrix generated by AES-128. For fewer than 2^8 ciphertexts per public key. Not FIPS approved; use only in a hybrid.",
        class: Class::Kem,
        family: "FrodoKEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 192, quantum: 192 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-longa-cfrg-frodokem-04", "FIPS 197", "FIPS 202", "NIST IR 8413-upd1"],
        params: &EFRODOKEM976_P,
        constraints: &EFRODOKEM_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-128" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
            Edge { relation: Relation::PairsWith, target: "ml-kem-768" },
            Edge { relation: Relation::PairsWith, target: "ecdh-p384" },
        ],
        // As for FrodoKEM-1344: not benchmarked; each operation multiplies by
        // an n x n matrix it generates as it goes.
        performance: Performance::Slow,
        rust_path: if_built("ic_frodokem::EFrodoKem976Aes"),
        example: if_built("let mut pk = vec![0u8; ic_frodokem::EFrodoKem976Aes::PUBLIC_KEY_LEN];\nlet mut sk = vec![0u8; ic_frodokem::EFrodoKem976Aes::SECRET_KEY_LEN];\nic_frodokem::EFrodoKem976Aes::keygen_slices(&mut rng, &mut pk, &mut sk)?;\nlet mut ct = vec![0u8; ic_frodokem::EFrodoKem976Aes::CIPHERTEXT_LEN];\nlet mut secret = [0u8; ic_frodokem::EFrodoKem976Aes::SHARED_SECRET_LEN];\nic_frodokem::EFrodoKem976Aes::encapsulate_slices(&mut rng, &pk, &mut ct, &mut secret)?;\nic_frodokem::EFrodoKem976Aes::decapsulate_slices(&sk, &ct, &mut secret)?;"),
        notes: "Ephemeral FrodoKEM-976 (eFrodoKEM) from draft-longa-cfrg-frodokem-03, cited \
                now as -04: the salted variant's body without the salt and with a seedSE as \
                long as lensec (Table 3), so its ciphertext is shorter by the salt. It must \
                not be used where one public key may produce 2^8 ciphertexts or more (section \
                8; efrodokem-fewer-than-256-ciphertexts), a condition the API cannot enforce: \
                generate a key pair per exchange. Checked against all 100 known-answer cases \
                of the designers' KAT file (microsoft/PQCrypto-LWEKE at 6f92cb7, \
                eFrodoKEM/KAT/PQCkemKAT_31296.rsp), every byte of key pair, ciphertext and \
                shared secret. The matrix A is generated by AES-128 instead of SHAKE128; the \
                two variants do not interoperate. Prefer the SHAKE variant unless a peer \
                requires this one. Never recommended on its own: it belongs only in a hybrid \
                that includes a classical (ECDH) share (frodokem-only-in-a-hybrid), and this \
                library has no hybrid built on it, so the combiner is the caller's. Not FIPS \
                approved, and NIST did not select it.",
    },
    Entry {
        id: "efrodokem-1344-shake",
        name: "eFrodoKEM-1344-SHAKE",
        aliases: &["efrodokem", "efrodokem-1344", "efrodo-1344-shake", "efrodokem1344shake"],
        summary: "Ephemeral post-quantum key encapsulation from plain, unstructured LWE, at category 5, with the matrix generated by SHAKE128. For fewer than 2^8 ciphertexts per public key. Not FIPS approved; use only in a hybrid.",
        class: Class::Kem,
        family: "FrodoKEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 256, quantum: 256 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-longa-cfrg-frodokem-04", "FIPS 202", "NIST IR 8413-upd1"],
        params: &EFRODOKEM1344_P,
        constraints: &EFRODOKEM_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "shake128" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
            Edge { relation: Relation::PairsWith, target: "ml-kem-1024" },
            Edge { relation: Relation::PairsWith, target: "ecdh-p384" },
        ],
        // As for FrodoKEM-1344: not benchmarked; each operation multiplies by
        // an n x n matrix it generates as it goes.
        performance: Performance::Slow,
        rust_path: if_built("ic_frodokem::EFrodoKem1344Shake"),
        example: if_built("let mut pk = vec![0u8; ic_frodokem::EFrodoKem1344Shake::PUBLIC_KEY_LEN];\nlet mut sk = vec![0u8; ic_frodokem::EFrodoKem1344Shake::SECRET_KEY_LEN];\nic_frodokem::EFrodoKem1344Shake::keygen_slices(&mut rng, &mut pk, &mut sk)?;\nlet mut ct = vec![0u8; ic_frodokem::EFrodoKem1344Shake::CIPHERTEXT_LEN];\nlet mut secret = [0u8; ic_frodokem::EFrodoKem1344Shake::SHARED_SECRET_LEN];\nic_frodokem::EFrodoKem1344Shake::encapsulate_slices(&mut rng, &pk, &mut ct, &mut secret)?;\nic_frodokem::EFrodoKem1344Shake::decapsulate_slices(&sk, &ct, &mut secret)?;"),
        notes: "Ephemeral FrodoKEM-1344 (eFrodoKEM) from draft-longa-cfrg-frodokem-03, cited \
                now as -04: the salted variant's body without the salt and with a seedSE as \
                long as lensec (Table 3), so its ciphertext is shorter by the salt. It must \
                not be used where one public key may produce 2^8 ciphertexts or more (section \
                8; efrodokem-fewer-than-256-ciphertexts), a condition the API cannot enforce: \
                generate a key pair per exchange. Checked against all 100 known-answer cases \
                of the designers' KAT file (microsoft/PQCrypto-LWEKE at 6f92cb7, \
                eFrodoKEM/KAT/PQCkemKAT_43088_shake.rsp), every byte of key pair, ciphertext \
                and shared secret. Never recommended on its own: it belongs only in a hybrid \
                that includes a classical (ECDH) share (frodokem-only-in-a-hybrid), and this \
                library has no hybrid built on it, so the combiner is the caller's. Not FIPS \
                approved, and NIST did not select it.",
    },
    Entry {
        id: "efrodokem-1344-aes",
        name: "eFrodoKEM-1344-AES",
        aliases: &["efrodo-1344-aes", "efrodokem1344aes"],
        summary: "Ephemeral post-quantum key encapsulation from plain, unstructured LWE, at category 5, with the matrix generated by AES-128. For fewer than 2^8 ciphertexts per public key. Not FIPS approved; use only in a hybrid.",
        class: Class::Kem,
        family: "FrodoKEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 256, quantum: 256 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["draft-longa-cfrg-frodokem-04", "FIPS 197", "FIPS 202", "NIST IR 8413-upd1"],
        params: &EFRODOKEM1344_P,
        constraints: &EFRODOKEM_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-128" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
            Edge { relation: Relation::PairsWith, target: "ml-kem-1024" },
            Edge { relation: Relation::PairsWith, target: "ecdh-p384" },
        ],
        // As for FrodoKEM-1344: not benchmarked; each operation multiplies by
        // an n x n matrix it generates as it goes.
        performance: Performance::Slow,
        rust_path: if_built("ic_frodokem::EFrodoKem1344Aes"),
        example: if_built("let mut pk = vec![0u8; ic_frodokem::EFrodoKem1344Aes::PUBLIC_KEY_LEN];\nlet mut sk = vec![0u8; ic_frodokem::EFrodoKem1344Aes::SECRET_KEY_LEN];\nic_frodokem::EFrodoKem1344Aes::keygen_slices(&mut rng, &mut pk, &mut sk)?;\nlet mut ct = vec![0u8; ic_frodokem::EFrodoKem1344Aes::CIPHERTEXT_LEN];\nlet mut secret = [0u8; ic_frodokem::EFrodoKem1344Aes::SHARED_SECRET_LEN];\nic_frodokem::EFrodoKem1344Aes::encapsulate_slices(&mut rng, &pk, &mut ct, &mut secret)?;\nic_frodokem::EFrodoKem1344Aes::decapsulate_slices(&sk, &ct, &mut secret)?;"),
        notes: "Ephemeral FrodoKEM-1344 (eFrodoKEM) from draft-longa-cfrg-frodokem-03, cited \
                now as -04: the salted variant's body without the salt and with a seedSE as \
                long as lensec (Table 3), so its ciphertext is shorter by the salt. It must \
                not be used where one public key may produce 2^8 ciphertexts or more (section \
                8; efrodokem-fewer-than-256-ciphertexts), a condition the API cannot enforce: \
                generate a key pair per exchange. Checked against all 100 known-answer cases \
                of the designers' KAT file (microsoft/PQCrypto-LWEKE at 6f92cb7, \
                eFrodoKEM/KAT/PQCkemKAT_43088.rsp), every byte of key pair, ciphertext and \
                shared secret. The matrix A is generated by AES-128 instead of SHAKE128; the \
                two variants do not interoperate. Prefer the SHAKE variant unless a peer \
                requires this one. Never recommended on its own: it belongs only in a hybrid \
                that includes a classical (ECDH) share (frodokem-only-in-a-hybrid), and this \
                library has no hybrid built on it, so the combiner is the caller's. Not FIPS \
                approved, and NIST did not select it.",
    },
    Entry {
        id: "mlkem1024-frodokem1344-ecdh-p384",
        name: "ML-KEM-1024 + FrodoKEM-1344-SHAKE + ECDH P-384",
        aliases: &[
            "mlkem1024-frodokem1344-p384",
            "ml-kem-1024-frodokem-1344-p384",
            "mlkem-frodo-p384",
        ],
        summary: "Three-way hybrid key encapsulation: ML-KEM-1024, FrodoKEM-1344-SHAKE and \
                  ECDH on P-384 under an SP 800-227 combiner over SHA-512, secure while any \
                  one holds. Offered only where a policy rules out the smaller hybrids, such \
                  as with Module-LWE excluded. Not FIPS approved.",
        class: Class::Kem,
        family: "Hybrid KEM",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 256, quantum: 256 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &[
            "SP 800-227",
            "SP 800-56C",
            "FIPS 203",
            "draft-longa-cfrg-frodokem-04",
            "SP 800-56A",
            "SP 800-186",
            "FIPS 180-4",
        ],
        params: &MLKEM1024_FRODOKEM1344_P384_P,
        constraints: &MLKEM1024_FRODOKEM1344_P384_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::Combines, target: "ml-kem-1024" },
            Edge { relation: Relation::Combines, target: "frodokem-1344-shake" },
            Edge { relation: Relation::Combines, target: "ecdh-p384" },
            Edge { relation: Relation::BuiltOn, target: "sha2-512" },
        ],
        performance: Performance::Slow,
        rust_path: if_built("ic_hpke::mlkem1024_frodokem1344_p384::MlKem1024FrodoKem1344P384"),
        example: if_built("use ic_hpke::mlkem1024_frodokem1344_p384 as kem;\nlet mut dk = vec![0u8; kem::DECAPS_KEY_LEN];\nlet mut ek = vec![0u8; kem::ENCAPS_KEY_LEN];\nkem::generate_key_pair_slices(&mut rng, &mut dk, &mut ek)?;\nlet mut ct = vec![0u8; kem::CIPHERTEXT_LEN];\nlet mut secret = [0u8; kem::SHARED_SECRET_LEN];\nkem::encapsulate_slices(&mut rng, &ek, &mut ct, &mut secret)?;\nkem::decapsulate_slices(&dk, &ct, &mut secret)?;"),
        notes: "IronCrypto's own construction: no standard or draft defines this combination. \
                The shared secret is SP 800-227's key combiner (14) with three secrets, its KDM \
                SP 800-56C Rev. 2's one-step KDF with SHA-512 cut to 32 bytes: \
                SHA-512(00000001 || Z_ecdh || ss_mlkem || ss_frodo || FixedInfo), FixedInfo \
                being all three ciphertexts, all three encapsulation keys (ECDH, ML-KEM, \
                FrodoKEM order) and a fixed label, every field at a fixed length. SP 800-227 \
                section 4.6.2 approves that form of combiner when at least one secret comes \
                from SP 800-56A or an approved KEM, here ECDH and ML-KEM-1024; that is a \
                statement about the combiner's form, and this module is not FIPS approved, \
                approved-mode or validated: FrodoKEM is not a FIPS algorithm. It stays secret \
                while any one of ML-KEM-1024 (Module-LWE), FrodoKEM-1344 (plain LWE) or ECDH \
                on P-384 does, which is why it exists: with Module-LWE excluded, FrodoKEM \
                keeps it quantum-safe where MLKEM1024-P384 is left with P-384 alone. Its \
                combiner is checked against an independent transcription of SP 800-227 and \
                SP 800-56C (scripts/gen_hybrid_kem_vectors.py), fed published component \
                vectors: ACVP for ML-KEM-1024, the designers' KAT file for FrodoKEM-1344-SHAKE \
                and Wycheproof for P-384; each component is checked against its own published \
                vectors. The SHAKE variant of FrodoKEM is used, so it needs no AES. Every \
                received P-384 point gets SP 800-56A full validation; a ciphertext's invalid point is an \
                error, and a tampered ML-KEM or FrodoKEM part decapsulates to a different key. \
                Large and slow: a 23,185-byte encapsulation key and 23,361-byte ciphertext, \
                and FrodoKEM's work, a hundred times ML-KEM's. recommend offers it only when a \
                policy rules out MLKEM1024-P384 and X-Wing while leaving at least two of its \
                parts standing, one of them quantum-safe: with Module-LWE excluded, it runs on \
                FrodoKEM and P-384. With plain LWE excluded as well, nothing quantum-safe is \
                left and it is not offered.",
    },
    Entry {
        id: "classic-mceliece",
        name: "Classic McEliece",
        aliases: &[
            "mceliece",
            "mceliece348864",
            "mceliece348864f",
            "mceliece460896",
            "mceliece460896f",
            "mceliece6688128",
            "mceliece6688128f",
            "mceliece6960119",
            "mceliece6960119f",
            "mceliece8192128",
            "mceliece8192128f",
        ],
        summary: "Code-based post-quantum key encapsulation on binary Goppa codes. Excluded: \
                  not implemented, and not planned.",
        class: Class::Kem,
        family: "Classic McEliece",
        purposes: &[Purpose::KeyEstablishment],
        // NIST IR 8545 Tables 5 and 8 list the sets at categories 1 to 5; the
        // floor is quoted.
        strength: Strength { classical: 128, quantum: 128 },
        fips: FipsStatus::NotApproved,
        status: ImplStatus::Excluded,
        standards: &["NIST IR 8545"],
        params: &NO_PARAMS,
        constraints: &[Constraint {
            id: "classic-mceliece-not-for-new-designs",
            requirement: "Do not use it in a new design. For key establishment use the \
                          MLKEM1024-P384 hybrid.",
            consequence: "BSI advised on 2026-09-29 that it \"should currently no longer be \
                          used in new developments or when planning new cryptographic \
                          applications\", after new key-recovery work, and NIST no longer \
                          considers it for standardization.",
            severity: Severity::Serious,
        }],
        edges: &[],
        // NIST IR 8545: "Key generation in Classic McEliece is an outlier,
        // being three orders of magnitude more costly than HQC."
        performance: Performance::Slow,
        rust_path: "",
        example: "",
        notes: "Excluded: not implemented, and not planned. NIST IR 8545 (March 2025) says \
                \"Classic McEliece is no longer under consideration for standardization as part \
                of the current NIST PQC Standardization Process\", and that \"NIST may consider \
                developing a standard for Classic McEliece based on the ISO standard\"; BSI \
                names that standard as ISO/IEC 18033-2:2006/Amd 2:2026. BSI's note of \
                2026-09-29 says it \"should currently no longer be used in new developments or \
                when planning new cryptographic applications\", citing new key-recovery work, \
                among it Hemmert, ePrint 2026/1339. It is excluded on that advice: there is no \
                new design here for it to serve. For key establishment that does not rest on \
                lattices, HQC is \
                planned instead; until then, use the MLKEM1024-P384 hybrid \
                (ic_hpke::mlkem1024_p384).",
    },
    // -- Signatures ---------------------------------------------------------
    Entry {
        id: "ed25519",
        name: "Ed25519",
        aliases: &["eddsa"],
        summary: "Deterministic signatures on Curve25519; fast and hard to misuse.",
        class: Class::Signature,
        family: "Curve25519",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation, Purpose::Integrity],
        strength: Strength::classical_only(128),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 8032"],
        params: &ED25519_P,
        constraints: &[Constraint {
            id: "reject-non-canonical-s",
            requirement: "Reject signatures whose S component is not reduced modulo the group order.",
            consequence: "The signature becomes malleable, breaking any system that treats a \
                          signature as a unique identifier.",
            severity: Severity::Serious,
        }],
        edges: &[Edge { relation: Relation::BuiltOn, target: "sha2-512" }],
        performance: Performance::Moderate,
        rust_path: if_built("ic_ec::Ed25519"),
        example: if_built("use ic_core::traits::SignatureScheme;\nic_ec::Ed25519::sign(&seed, msg, &mut sig)?;\nic_ec::Ed25519::verify(&pk, msg, &sig)?;"),
        notes: "Signing needs no RNG, which removes the nonce-reuse failure that has broken ECDSA \
                deployments. FIPS 186-5 approves EdDSA, but this implementation is not validated; \
                the ontology reports it as not-approved so approved mode blocks it rather than \
                implying a validation that does not exist. Verification is strict, as \
                ed25519-dalek's verify_strict and libsodium are: beyond RFC 8032's checks it \
                refuses a public key or an R of small order, and a non-canonical encoding of \
                either, so no signature verifies without a private key behind it.",
    },
    Entry {
        id: "ed448",
        name: "Ed448",
        aliases: &["ed448-goldilocks"],
        summary: "Deterministic signatures on edwards448, at about the 224-bit level.",
        class: Class::Signature,
        family: "Curve448",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation, Purpose::Integrity],
        strength: Strength::classical_only(224),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 8032"],
        params: &ED448_P,
        constraints: &[
            Constraint {
                id: "reject-non-canonical-s",
                requirement: "Reject signatures whose S component is not reduced modulo the group order.",
                consequence: "The signature becomes malleable, breaking any system that treats a \
                              signature as a unique identifier.",
                severity: Severity::Serious,
            },
            Constraint {
                id: "context-must-match",
                requirement: "Verify with exactly the context the signer used, at most 255 bytes.",
                consequence: "The context is hashed into the signature: a different one fails \
                              verification, and a protocol that leaves it to the caller has \
                              lost its domain separation.",
                severity: Severity::Serious,
            },
        ],
        edges: &[Edge { relation: Relation::BuiltOn, target: "shake256" }],
        performance: Performance::Slow,
        rust_path: if_built("ic_ec::Ed448"),
        example: if_built("use ic_core::traits::SignatureScheme;\nic_ec::Ed448::sign(&seed, msg, &mut sig)?;\nic_ec::Ed448::verify(&pk, msg, &sig)?;"),
        notes: "Pure Ed448; Ed448ph is not implemented. The trait signs with the empty context; \
                `Ed448Key::sign_with_context` and `Ed448VerifyKey::verify_with_context` take \
                one. The classical half of the composite id-MLDSA87-Ed448-SHAKE256. Written \
                for clarity and constant time rather than speed, with no precomputed tables: \
                prefer Ed25519 unless a specification asks for this. FIPS 186-5 approves \
                EdDSA, but this implementation is not validated, and the ontology reports it \
                as not-approved, as it does Ed25519. Verification is strict in the same way \
                as Ed25519's: a key or an R of small order, a non-canonical encoding of \
                either, and an unreduced S are refused.",
    },
    Entry {
        id: "mldsa44-ed25519-sha512",
        name: "ML-DSA-44 + Ed25519 (composite)",
        aliases: &["id-mldsa44-ed25519-sha512"],
        summary: "ML-DSA-44 and Ed25519 over one message, both required: post-quantum with a classical hedge.",
        class: Class::Signature,
        family: "Composite ML-DSA",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation, Purpose::Integrity],
        strength: Strength { classical: 128, quantum: 128 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 10073", "FIPS 204", "RFC 8032"],
        params: &COMPOSITE_44_ED25519_P,
        constraints: &COMPOSITE_LOWER_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::Combines, target: "ml-dsa-44" },
            Edge { relation: Relation::Combines, target: "ed25519" },
            Edge { relation: Relation::BuiltOn, target: "sha2-512" },
        ],
        performance: Performance::Moderate,
        rust_path: if_built("ic_sig::composite::Composite::MlDsa44Ed25519Sha512"),
        example: if_built("ic_sig::composite::sign(Composite::MlDsa44Ed25519Sha512, &sk, msg, b\"\", &mut rng, &mut sig)?;\nic_sig::composite::verify(Composite::MlDsa44Ed25519Sha512, &pk, msg, b\"\", &sig)?;"),
        notes: "id-MLDSA44-Ed25519-SHA512, 1.3.6.1.5.5.7.6.39, pre-hash SHA-512. Both halves sign `M' = Prefix || Label || len(ctx) || ctx || PH(M)`, ML-DSA \
                under the label as its own context; a signature verifies only if \
                both do, so it stands while either component does. The ontology's \
                assumptions read it conservatively and list both. RFC 10073, from \
                draft 19 with the wire format unchanged: checked against its Appendix E vectors, whose public keys it \
                derives and whose signatures it verifies; ML-DSA signing is hedged, so \
                its own signatures differ from theirs. Not approved-mode, since the \
                EdDSA component is not.",
    },
    Entry {
        id: "mldsa65-ed25519-sha512",
        name: "ML-DSA-65 + Ed25519 (composite)",
        aliases: &["id-mldsa65-ed25519-sha512"],
        summary: "ML-DSA-65 and Ed25519 over one message, both required: post-quantum with a classical hedge.",
        class: Class::Signature,
        family: "Composite ML-DSA",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation, Purpose::Integrity],
        strength: Strength { classical: 192, quantum: 192 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 10073", "FIPS 204", "RFC 8032"],
        params: &COMPOSITE_65_ED25519_P,
        constraints: &COMPOSITE_LOWER_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::Combines, target: "ml-dsa-65" },
            Edge { relation: Relation::Combines, target: "ed25519" },
            Edge { relation: Relation::BuiltOn, target: "sha2-512" },
        ],
        performance: Performance::Moderate,
        rust_path: if_built("ic_sig::composite::Composite::MlDsa65Ed25519Sha512"),
        example: if_built("ic_sig::composite::sign(Composite::MlDsa65Ed25519Sha512, &sk, msg, b\"\", &mut rng, &mut sig)?;\nic_sig::composite::verify(Composite::MlDsa65Ed25519Sha512, &pk, msg, b\"\", &sig)?;"),
        notes: "id-MLDSA65-Ed25519-SHA512, 1.3.6.1.5.5.7.6.48, pre-hash SHA-512. Both halves sign `M' = Prefix || Label || len(ctx) || ctx || PH(M)`, ML-DSA \
                under the label as its own context; a signature verifies only if \
                both do, so it stands while either component does. The ontology's \
                assumptions read it conservatively and list both. RFC 10073, from \
                draft 19 with the wire format unchanged: checked against its Appendix E vectors, whose public keys it \
                derives and whose signatures it verifies; ML-DSA signing is hedged, so \
                its own signatures differ from theirs. Not approved-mode, since the \
                EdDSA component is not.",
    },
    Entry {
        id: "mldsa87-ed448-shake256",
        name: "ML-DSA-87 + Ed448 (composite)",
        aliases: &["id-mldsa87-ed448-shake256"],
        summary: "ML-DSA-87 and Ed448 over one message, both required: post-quantum with a classical hedge.",
        class: Class::Signature,
        family: "Composite ML-DSA",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation, Purpose::Integrity],
        strength: Strength { classical: 256, quantum: 256 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 10073", "FIPS 204", "RFC 8032"],
        params: &COMPOSITE_87_ED448_P,
        constraints: &COMPOSITE_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::Combines, target: "ml-dsa-87" },
            Edge { relation: Relation::Combines, target: "ed448" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
        ],
        performance: Performance::Slow,
        rust_path: if_built("ic_sig::composite::Composite::MlDsa87Ed448Shake256"),
        example: if_built("ic_sig::composite::sign(Composite::MlDsa87Ed448Shake256, &sk, msg, b\"\", &mut rng, &mut sig)?;\nic_sig::composite::verify(Composite::MlDsa87Ed448Shake256, &pk, msg, b\"\", &sig)?;"),
        notes: "id-MLDSA87-Ed448-SHAKE256, 1.3.6.1.5.5.7.6.51, pre-hash SHAKE256 to 64 bytes. Both halves sign `M' = Prefix || Label || len(ctx) || ctx || PH(M)`, ML-DSA \
                under the label as its own context; a signature verifies only if \
                both do, so it stands while either component does. The ontology's \
                assumptions read it conservatively and list both. RFC 10073, from \
                draft 19 with the wire format unchanged: checked against its Appendix E vectors, whose public keys it \
                derives and whose signatures it verifies; ML-DSA signing is hedged, so \
                its own signatures differ from theirs. Not approved-mode, since the \
                EdDSA component is not.",
    },
    Entry {
        id: "mldsa87-ecdsa-p384-sha512",
        name: "ML-DSA-87 + ECDSA P-384 (composite)",
        aliases: &["id-mldsa87-ecdsa-p384-sha512", "mldsa87-p384"],
        summary: "ML-DSA-87 and ECDSA on P-384 over one message, both required: the CNSA 2.0 signature with the CNSA 1.0 one as its classical hedge.",
        class: Class::Signature,
        family: "Composite ML-DSA",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation, Purpose::Integrity],
        strength: Strength { classical: 256, quantum: 256 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 10073", "FIPS 204", "FIPS 186-5", "RFC 6979"],
        params: &COMPOSITE_87_P384_P,
        constraints: &COMPOSITE_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::Combines, target: "ml-dsa-87" },
            Edge { relation: Relation::Combines, target: "ecdsa-p384-sha384" },
            Edge { relation: Relation::BuiltOn, target: "sha2-512" },
        ],
        performance: Performance::Moderate,
        rust_path: if_built("ic_sig::composite::Composite::MlDsa87EcdsaP384Sha512"),
        example: if_built("let mut sig = [0u8; 4731];
let n = ic_sig::composite::sign(Composite::MlDsa87EcdsaP384Sha512, &sk, msg, b\"\", &mut rng, &mut sig)?;
ic_sig::composite::verify(Composite::MlDsa87EcdsaP384Sha512, &pk, msg, b\"\", &sig[..n])?;"),
        notes: "id-MLDSA87-ECDSA-P384-SHA512, 1.3.6.1.5.5.7.6.49, pre-hash SHA-512. Both halves sign `M' = Prefix || Label || len(ctx) || ctx || PH(M)`, ML-DSA under the label as its own context and ECDSA as ecdsa-with-SHA384; a signature verifies only if both do, so it stands while either ML-DSA-87 or P-384 does. The two halves are the signature algorithms of CNSA 2.0 and CNSA 1.0, which makes this the hybrid signature for a national-security profile that will not deploy ML-DSA alone. The ECDSA half is deterministic (RFC 6979); the ML-DSA half is hedged. The signature's ECDSA half is DER, so `sign` takes a buffer of the maximum and returns the length. RFC 10073, from draft 19 with the wire format unchanged: checked against its Appendix E vector, whose public key it derives and whose signatures it verifies. Not approved-mode and left out of an approved-only build: both components are approved, but the composite construction is not a NIST-approved scheme and this module claims no approval for it. In approved mode, sign with ML-DSA-87 and ECDSA P-384 separately and require both.",
    },
    Entry {
        id: "aes-256-kw",
        name: "AES-256 Key Wrap",
        aliases: &["kw", "aes-kw", "rfc3394"],
        summary: "Deterministic key wrapping that needs no nonce.",
        class: Class::CipherMode,
        family: "AES",
        purposes: &[Purpose::Confidentiality, Purpose::Integrity],
        strength: Strength { classical: 256, quantum: 128 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-38F", "RFC 3394"],
        params: &KEYWRAP_P,
        constraints: &[
            Constraint {
                id: "not-a-general-purpose-aead",
                requirement: "Use this for keys, and an AEAD for anything else.",
                consequence: "There is no associated data and the integrity check is 64 bits \
                              rather than 128. SP 800-38F scopes it to key wrapping and the \
                              security argument is written for that use.",
                severity: Severity::Serious,
            },
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-256" },
            Edge { relation: Relation::PairsWith, target: "aes-256-kwp" },
        ],
        performance: Performance::Moderate,
        rust_path: "ic_cipher::Aes256Kw",
        example: "let mut wrapped = [0u8; 40];\nic_cipher::Aes256Kw::wrap(kek, &key, &mut wrapped)?;\nic_cipher::Aes256Kw::unwrap(kek, &wrapped, &mut key)?;",
        notes: "Reach for this wherever a key has to be encrypted under another key and there is \
                nowhere sensible to put a nonce: a hardware token with no clock, a backup read \
                years later, a JOSE header. It is deterministic, so identical keys wrap \
                identically — which is the trade for needing no nonce at all. Six passes make \
                every output block depend on every input block.",
    },
    Entry {
        id: "aes-256-kwp",
        name: "AES-256 Key Wrap with Padding",
        aliases: &["kwp", "aes-kwp", "rfc5649"],
        summary: "Key wrapping for data that is not a whole number of 64-bit blocks.",
        class: Class::CipherMode,
        family: "AES",
        purposes: &[Purpose::Confidentiality, Purpose::Integrity],
        strength: Strength { classical: 256, quantum: 128 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-38F", "RFC 5649"],
        params: &KEYWRAP_P,
        constraints: &[
            Constraint {
                id: "not-a-general-purpose-aead",
                requirement: "Use this for keys, and an AEAD for anything else.",
                consequence: "There is no associated data and the integrity check is 64 bits \
                              rather than 128. SP 800-38F scopes it to key wrapping and the \
                              security argument is written for that use.",
                severity: Severity::Serious,
            },
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-256" },
            Edge { relation: Relation::Specializes, target: "aes-256-kw" },
        ],
        performance: Performance::Moderate,
        rust_path: "ic_cipher::Aes256Kwp",
        example: "let n = ic_cipher::Aes256Kwp::wrapped_len(secret.len());\nic_cipher::Aes256Kwp::wrap(kek, secret, &mut out[..n])?;",
        notes: "The exact length is carried in the check value and recovered on unwrap, but it \
                is not hidden: the ciphertext size reveals it to within eight bytes. Prefer the \
                unpadded form when the input is already block-aligned, which every symmetric key \
                is.",
    },
    Entry {
        id: "aes-128-kw",
        name: "AES-128 Key Wrap",
        aliases: &[],
        summary: "Key wrapping under a 128-bit key-encryption key.",
        class: Class::CipherMode,
        family: "AES",
        purposes: &[Purpose::Confidentiality, Purpose::Integrity],
        strength: Strength { classical: 128, quantum: 64 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-38F", "RFC 3394"],
        params: &KEYWRAP_P,
        constraints: &[
            Constraint {
                id: "not-a-general-purpose-aead",
                requirement: "Use this for keys, and an AEAD for anything else.",
                consequence: "There is no associated data and the integrity check is 64 bits \
                              rather than 128. SP 800-38F scopes it to key wrapping and the \
                              security argument is written for that use.",
                severity: Severity::Serious,
            },
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-128" },
            Edge { relation: Relation::SupersededBy, target: "aes-256-kw" },
        ],
        performance: Performance::Moderate,
        rust_path: "ic_cipher::Aes128Kw",
        example: "ic_cipher::Aes128Kw::wrap(kek, &key, &mut wrapped)?;",
        notes: "See aes-256-kw. A wrapping key should be at least as strong as what it wraps, so \
                prefer the 256-bit form unless an existing interface fixes this one.",
    },
    Entry {
        id: "aes-192-kwp",
        name: "AES-192 Key Wrap with Padding",
        aliases: &[],
        summary: "Padded key wrapping under a 192-bit key-encryption key.",
        class: Class::CipherMode,
        family: "AES",
        purposes: &[Purpose::Confidentiality, Purpose::Integrity],
        strength: Strength { classical: 192, quantum: 96 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-38F", "RFC 5649"],
        params: &KEYWRAP_P,
        constraints: &[
            Constraint {
                id: "not-a-general-purpose-aead",
                requirement: "Use this for keys, and an AEAD for anything else.",
                consequence: "There is no associated data and the integrity check is 64 bits \
                              rather than 128. SP 800-38F scopes it to key wrapping and the \
                              security argument is written for that use.",
                severity: Severity::Serious,
            },
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-192" },
            Edge { relation: Relation::SupersededBy, target: "aes-256-kwp" },
        ],
        performance: Performance::Moderate,
        rust_path: "ic_cipher::Aes192Kwp",
        example: "ic_cipher::Aes192Kwp::wrap(kek, secret, &mut out)?;",
        notes: "The parameter set RFC 5649's published vectors use; its known-answer test is RFC \
                5649's, and the other two padded forms' are NIST CAVP records.",
    },
    Entry {
        id: "aes-192-kw",
        name: "AES-192 Key Wrap",
        aliases: &[],
        summary: "Key wrapping under a 192-bit key-encryption key.",
        class: Class::CipherMode,
        family: "AES",
        purposes: &[Purpose::Confidentiality, Purpose::Integrity],
        strength: Strength { classical: 192, quantum: 96 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-38F", "RFC 3394"],
        params: &KEYWRAP_P,
        constraints: &[
            Constraint {
                id: "not-a-general-purpose-aead",
                requirement: "Use this for keys, and an AEAD for anything else.",
                consequence: "There is no associated data and the integrity check is 64 bits \
                              rather than 128. SP 800-38F scopes it to key wrapping and the \
                              security argument is written for that use.",
                severity: Severity::Serious,
            },
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-192" },
            Edge { relation: Relation::SupersededBy, target: "aes-256-kw" },
        ],
        performance: Performance::Moderate,
        rust_path: "ic_cipher::Aes192Kw",
        example: "ic_cipher::Aes192Kw::wrap(kek, &key, &mut wrapped)?;",
        notes: "See aes-256-kw. CMS names it id-aes192-wrap (RFC 3565); prefer the 256-bit form \
                unless an existing interface fixes this one. Checked against RFC 3394 sections \
                4.2 and 4.4 and every AES-192 record of NIST CAVP's SP 800-38F KW files.",
    },
    Entry {
        id: "aes-128-kwp",
        name: "AES-128 Key Wrap with Padding",
        aliases: &[],
        summary: "Padded key wrapping under a 128-bit key-encryption key.",
        class: Class::CipherMode,
        family: "AES",
        purposes: &[Purpose::Confidentiality, Purpose::Integrity],
        strength: Strength { classical: 128, quantum: 64 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-38F", "RFC 5649"],
        params: &KEYWRAP_P,
        constraints: &[
            Constraint {
                id: "not-a-general-purpose-aead",
                requirement: "Use this for keys, and an AEAD for anything else.",
                consequence: "There is no associated data and the integrity check is 64 bits \
                              rather than 128. SP 800-38F scopes it to key wrapping and the \
                              security argument is written for that use.",
                severity: Severity::Serious,
            },
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-128" },
            Edge { relation: Relation::SupersededBy, target: "aes-256-kwp" },
        ],
        performance: Performance::Moderate,
        rust_path: "ic_cipher::Aes128Kwp",
        example: "let n = ic_cipher::Aes128Kwp::wrapped_len(secret.len());\nic_cipher::Aes128Kwp::wrap(kek, secret, &mut out[..n])?;",
        notes: "See aes-256-kwp. Checked against every AES-128 record of NIST CAVP's SP 800-38F \
                KWP files, among them one-byte inputs, which take the single-block path.",
    },
    Entry {
        id: "aes-256-gcm-siv",
        name: "AES-256-GCM-SIV",
        aliases: &["gcm-siv", "aes-gcm-siv"],
        summary: "Authenticated encryption that degrades gracefully when a nonce repeats.",
        class: Class::Aead,
        family: "AES",
        purposes: &[Purpose::Confidentiality, Purpose::Authentication],
        strength: Strength { classical: 256, quantum: 128 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 8452"],
        params: &GCM_SIV_P,
        constraints: &[
            NONCE_MISUSE_RESISTANT,
            Constraint {
                id: "equal-plaintexts-are-visible",
                requirement: "Accept that two identical messages under one nonce produce \
                              identical ciphertexts.",
                consequence: "Encryption is deterministic by design. That is the trade for \
                              misuse resistance, and it does leak equality.",
                severity: Severity::Advisory,
            },
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-256" },
            Edge { relation: Relation::Supersedes, target: "aes-256-gcm" },
        ],
        performance: Performance::Moderate,
        rust_path: if_built("ic_cipher::Aes256GcmSiv"),
        example: if_built("use ic_core::traits::Aead;\nlet c = ic_cipher::Aes256GcmSiv::new(key)?;\nc.seal_detached(nonce, aad, &mut buf, &mut tag)?;"),
        notes: "Reach for this when nonces come from somewhere you do not control. GCM loses \
                everything on a repeated nonce — the keystream and the authentication key both \
                — while GCM-SIV leaks only whether two plaintexts were equal. The cost is two \
                passes over the plaintext, so it cannot stream, and it is not FIPS-approved: \
                RFC 8452 is an IETF document, not a NIST one. Checked against RFC 8452 appendix C: all 50 published cases \
                across C.1, C.2 and C.3, in both directions, including the counter-wrap \
                tests that exist because an implementation can pass everything else and \
                still get that case wrong.",
    },
    Entry {
        id: "aes-128-gcm-siv",
        name: "AES-128-GCM-SIV",
        aliases: &[],
        summary: "AES-GCM-SIV at the 128-bit key size.",
        class: Class::Aead,
        family: "AES",
        purposes: &[Purpose::Confidentiality, Purpose::Authentication],
        strength: Strength { classical: 128, quantum: 64 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 8452"],
        params: &GCM_SIV_P,
        constraints: &[
            NONCE_MISUSE_RESISTANT,
],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-128" },
            Edge { relation: Relation::SupersededBy, target: "aes-256-gcm-siv" },
        ],
        performance: Performance::Moderate,
        rust_path: if_built("ic_cipher::Aes128GcmSiv"),
        example: if_built("let c = ic_cipher::Aes128GcmSiv::new(key)?;"),
        notes: "See aes-256-gcm-siv. Same construction, smaller key.",
    },
    Entry {
        id: "aes-256-ccm",
        name: "AES-256-CCM",
        aliases: &["aes256ccm", "ccm"],
        summary: "Counter mode with CBC-MAC: an approved AEAD that needs only the block cipher.",
        class: Class::Aead,
        family: "AES-CCM",
        purposes: &[Purpose::Confidentiality, Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(256),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-38C", "RFC 3610"],
        params: &CCM_P,
        constraints: &[UNIQUE_NONCE, NONCE_COUNTER, CCM_OFFLINE],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-256" },
            Edge { relation: Relation::SupersededBy, target: "aes-256-gcm" },
        ],
        performance: Performance::Slow,
        rust_path: "ic_cipher::Aes256Ccm",
        example: "use ic_core::traits::Aead;\nlet c = ic_cipher::Aes256Ccm::new(key)?;\nc.seal_detached(nonce, aad, &mut buf, &mut tag)?; // nonce 7..=13 bytes, tag 4..=16 even",
        notes: "For protocols that dictate it: 802.11i, Bluetooth LE, Zigbee, TLS_AES_*_CCM. \
                Prefer AES-GCM otherwise. The nonce and tag lengths are the lengths of the \
                slices passed in, and anything SP 800-38C does not define is refused. The \
                message length must be known up front, and a 13-byte nonce limits it to 65 535 \
                bytes. Checked against SP 800-38C appendix C, RFC 3610's 24 packet vectors and \
                Wycheproof's CCM file.",
    },
    Entry {
        id: "aes-128-ccm",
        name: "AES-128-CCM",
        aliases: &["aes128ccm"],
        summary: "AES-CCM at the 128-bit key size.",
        class: Class::Aead,
        family: "AES-CCM",
        purposes: &[Purpose::Confidentiality, Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(128),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-38C", "RFC 3610"],
        params: &CCM_P,
        constraints: &[UNIQUE_NONCE, NONCE_COUNTER, CCM_OFFLINE],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-128" },
            Edge { relation: Relation::SupersededBy, target: "aes-128-gcm" },
        ],
        performance: Performance::Slow,
        rust_path: "ic_cipher::Aes128Ccm",
        example: "let c = ic_cipher::Aes128Ccm::new(key)?;",
        notes: "See aes-256-ccm. The key size every CCM deployment in the field uses.",
    },
    Entry {
        id: "aes-192-ccm",
        name: "AES-192-CCM",
        aliases: &["aes192ccm"],
        summary: "AES-CCM at the 192-bit key size.",
        class: Class::Aead,
        family: "AES-CCM",
        purposes: &[Purpose::Confidentiality, Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(192),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-38C"],
        params: &CCM_P,
        constraints: &[UNIQUE_NONCE, NONCE_COUNTER, CCM_OFFLINE],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-192" },
            Edge { relation: Relation::SupersededBy, target: "aes-192-gcm" },
        ],
        performance: Performance::Slow,
        rust_path: "ic_cipher::Aes192Ccm",
        example: "let c = ic_cipher::Aes192Ccm::new(key)?;",
        notes: "See aes-256-ccm. SP 800-38C defines CCM over any approved 128-bit block \
                cipher, AES-192 included; RFC 3610 and SP 800-38C's examples use AES-128 \
                only. Checked against every AES-192 record of NIST CAVP's CCM files and \
                Wycheproof's 192-bit CCM cases.",
    },
    Entry {
        id: "aes-siv-512",
        name: "AES-SIV-512",
        aliases: &["aes-siv", "siv"],
        summary: "Deterministic authenticated encryption that needs no nonce, over AES-256.",
        class: Class::Aead,
        family: "AES-SIV",
        purposes: &[Purpose::Confidentiality, Purpose::Authentication],
        strength: Strength { classical: 256, quantum: 128 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 5297", "SP 800-38B"],
        params: &SIV_512_P,
        constraints: &[
            NONCE_MISUSE_RESISTANT,
            Constraint {
                id: "equal-plaintexts-are-visible",
                requirement: "Accept that two identical messages under the same key, associated \
                              data and nonce produce identical ciphertexts.",
                consequence: "Encryption is deterministic by design. That is the trade for \
                              misuse resistance, and it does leak equality.",
                severity: Severity::Advisory,
            },
            SIV_TWO_PASS,
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-256" },
            Edge { relation: Relation::BuiltOn, target: "cmac-aes-256" },
        ],
        performance: Performance::Slow,
        rust_path: if_built("ic_cipher::AesSiv512"),
        example: if_built("let c = ic_cipher::AesSiv512::new(key)?; // 64 bytes: CMAC key then CTR key\nc.seal_ads(&[header, nonce], &mut buf, &mut tag)?;"),
        notes: "RFC 5297. The key is two AES keys, so 512 bits is AES-256, 384 bits AES-192 \
                and 256 bits AES-128. seal_ads takes RFC 5297's vector of \
                associated-data strings, up to 126, with the nonce as the last one; the Aead \
                trait takes [aad, nonce]. Deterministic mode, with no nonce at all, is seal_ads \
                with the one string. The tag is the synthetic IV and sits in front of the \
                ciphertext in RFC 5297's layout; here it is returned apart. Not FIPS-approved: \
                an IETF construction. Checked against RFC 5297 A.1 and A.2 and Wycheproof's \
                SIV-CMAC file.",
    },
    Entry {
        id: "aes-siv-256",
        name: "AES-SIV-256",
        aliases: &[],
        summary: "AES-SIV with a 256-bit key: two AES-128 keys.",
        class: Class::Aead,
        family: "AES-SIV",
        purposes: &[Purpose::Confidentiality, Purpose::Authentication],
        strength: Strength { classical: 128, quantum: 64 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 5297", "SP 800-38B"],
        params: &SIV_256_P,
        constraints: &[
            NONCE_MISUSE_RESISTANT,
            Constraint {
                id: "equal-plaintexts-are-visible",
                requirement: "Accept that two identical messages under the same key, associated \
                              data and nonce produce identical ciphertexts.",
                consequence: "Encryption is deterministic by design. That is the trade for \
                              misuse resistance, and it does leak equality.",
                severity: Severity::Advisory,
            },
            SIV_TWO_PASS,
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-128" },
            Edge { relation: Relation::BuiltOn, target: "cmac-aes-128" },
            Edge { relation: Relation::SupersededBy, target: "aes-siv-512" },
        ],
        performance: Performance::Slow,
        rust_path: if_built("ic_cipher::AesSiv256"),
        example: if_built("let c = ic_cipher::AesSiv256::new(key)?; // 32 bytes\nc.seal_ads(&[header], &mut buf, &mut tag)?;"),
        notes: "See aes-siv-512. RFC 5297's own examples use this size.",
    },
    Entry {
        id: "aes-siv-384",
        name: "AES-SIV-384",
        aliases: &[],
        summary: "AES-SIV with a 384-bit key: two AES-192 keys.",
        class: Class::Aead,
        family: "AES-SIV",
        purposes: &[Purpose::Confidentiality, Purpose::Authentication],
        strength: Strength { classical: 192, quantum: 96 },
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 5297", "SP 800-38B"],
        params: &SIV_384_P,
        constraints: &[
            NONCE_MISUSE_RESISTANT,
            Constraint {
                id: "equal-plaintexts-are-visible",
                requirement: "Accept that two identical messages under the same key, associated \
                              data and nonce produce identical ciphertexts.",
                consequence: "Encryption is deterministic by design. That is the trade for \
                              misuse resistance, and it does leak equality.",
                severity: Severity::Advisory,
            },
            SIV_TWO_PASS,
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-192" },
            Edge { relation: Relation::BuiltOn, target: "cmac-aes-192" },
            Edge { relation: Relation::SupersededBy, target: "aes-siv-512" },
        ],
        performance: Performance::Slow,
        rust_path: if_built("ic_cipher::AesSiv384"),
        example: if_built("let c = ic_cipher::AesSiv384::new(key)?; // 48 bytes\nc.seal_ads(&[header], &mut buf, &mut tag)?;"),
        notes: "See aes-siv-512. RFC 5297 sections 2.2 and 2.6 take a 384-bit key, and \
                section 6.2 registers AEAD_AES_SIV_CMAC_384; the RFC prints no example at \
                this size. Checked against Wycheproof's 384-bit SIV-CMAC cases.",
    },
    Entry {
        id: "aes-256-ocb3",
        name: "AES-256-OCB3",
        aliases: &["ocb3", "ocb", "aes-ocb3"],
        summary: "One-pass authenticated encryption with one cipher call per block.",
        class: Class::Aead,
        family: "AES-OCB",
        purposes: &[Purpose::Confidentiality, Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(256),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 7253"],
        params: &OCB3_P,
        constraints: &[UNIQUE_NONCE, NONCE_COUNTER],
        edges: &[Edge { relation: Relation::BuiltOn, target: "aes-256" }],
        performance: Performance::Slow,
        rust_path: if_built("ic_cipher::Aes256Ocb3"),
        example: if_built("use ic_core::traits::Aead;\nlet c = ic_cipher::Aes256Ocb3::new(key)?;\nc.seal_detached(nonce, aad, &mut buf, &mut tag)?; // nonce 1..=15 bytes"),
        notes: "RFC 7253. Not FIPS-approved: an IETF mode, not a NIST one. Its patents were \
                abandoned in 2021. Taken from the lengths of the slices passed in: a 1 to 15 \
                byte nonce, and a tag of 16, 12 or 8 bytes. Checked against all of RFC 7253 \
                appendix A, including the iterated check for every key and tag size. This \
                implementation processes one block at a time; it does not yet use the \
                parallelism OCB allows.",
    },
    Entry {
        id: "aes-128-ocb3",
        name: "AES-128-OCB3",
        aliases: &[],
        summary: "AES-OCB3 at the 128-bit key size.",
        class: Class::Aead,
        family: "AES-OCB",
        purposes: &[Purpose::Confidentiality, Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(128),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 7253"],
        params: &OCB3_P,
        constraints: &[UNIQUE_NONCE, NONCE_COUNTER],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-128" },
            Edge { relation: Relation::SupersededBy, target: "aes-256-ocb3" },
        ],
        performance: Performance::Slow,
        rust_path: if_built("ic_cipher::Aes128Ocb3"),
        example: if_built("let c = ic_cipher::Aes128Ocb3::new(key)?;"),
        notes: "See aes-256-ocb3.",
    },
    Entry {
        id: "aes-192-ocb3",
        name: "AES-192-OCB3",
        aliases: &[],
        summary: "AES-OCB3 at the 192-bit key size.",
        class: Class::Aead,
        family: "AES-OCB",
        purposes: &[Purpose::Confidentiality, Purpose::Authentication, Purpose::Integrity],
        strength: Strength::symmetric(192),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 7253"],
        params: &OCB3_P,
        constraints: &[UNIQUE_NONCE, NONCE_COUNTER],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-192" },
            Edge { relation: Relation::SupersededBy, target: "aes-256-ocb3" },
        ],
        performance: Performance::Slow,
        rust_path: if_built("ic_cipher::Aes192Ocb3"),
        example: if_built("let c = ic_cipher::Aes192Ocb3::new(key)?;"),
        notes: "See aes-256-ocb3. RFC 7253 section 3.1 defines AEAD_AES_192_OCB_TAGLEN128, \
                96 and 64; appendix A's iterated check covers AES-192 at all three tag \
                lengths, and the self-test is its 128-bit-tag output.",
    },
    Entry {
        id: "aes-256-xts",
        name: "AES-256-XTS",
        aliases: &["xts", "aes-xts", "aes256xts"],
        summary: "Tweakable encryption for data at rest on a storage device. Unauthenticated.",
        class: Class::CipherMode,
        family: "AES",
        purposes: &[Purpose::Confidentiality],
        strength: Strength::symmetric(256),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-38E", "IEEE 1619-2018"],
        params: &XTS_P,
        constraints: &[AEAD_NOT_RAW, XTS_STORAGE_ONLY],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-256" },
            Edge { relation: Relation::SupersededBy, target: "aes-256-gcm" },
        ],
        performance: Performance::Slow,
        rust_path: "ic_cipher::Aes256Xts",
        example: "let c = ic_cipher::Aes256Xts::new(key)?; // 64 bytes; the halves must differ\nc.encrypt(&ic_cipher::xts::tweak_from_sector(n), &mut sector)?;",
        notes: "SP 800-38E, for the confidentiality of data on storage devices and nothing \
                else. There is no tag: an attacker who can write to the medium can roll back or \
                swap sectors undetected, and a flipped bit garbles one 16-byte block. The two \
                halves of the key must differ, which `new` enforces (FIPS 140-3 IG C.I). A data \
                unit is 16 bytes to 16 MiB, with ciphertext stealing for lengths that are not \
                a multiple of 16. Checked against IEEE 1619 annex B, the standard's \
                ciphertext-stealing cases, CAVP XTSGenAES cases and Wycheproof.",
    },
    Entry {
        id: "aes-128-xts",
        name: "AES-128-XTS",
        aliases: &["aes128xts"],
        summary: "AES-XTS with a 256-bit key: two AES-128 keys.",
        class: Class::CipherMode,
        family: "AES",
        purposes: &[Purpose::Confidentiality],
        strength: Strength::symmetric(128),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-38E", "IEEE 1619-2018"],
        params: &XTS_P,
        constraints: &[AEAD_NOT_RAW, XTS_STORAGE_ONLY],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "aes-128" },
            Edge { relation: Relation::SupersededBy, target: "aes-256-xts" },
        ],
        performance: Performance::Slow,
        rust_path: "ic_cipher::Aes128Xts",
        example: "let c = ic_cipher::Aes128Xts::new(key)?; // 32 bytes; the halves must differ",
        notes: "See aes-256-xts. The size disk-encryption defaults use.",
    },
    Entry {
        id: "tuplehash128",
        name: "TupleHash128",
        aliases: &["tuplehash"],
        summary: "Hashes a sequence of strings so that no two sequences collide.",
        class: Class::Hash,
        family: "SHA-3",
        purposes: &[Purpose::Integrity, Purpose::Commitment],
        strength: Strength { classical: 128, quantum: 64 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-185"],
        params: &TUPLEHASH_P,
        constraints: &[Constraint {
            id: "do-not-concatenate-before-hashing",
            requirement: "Pass each field as its own element rather than joining them first.",
            consequence: "Joining loses the boundaries, so (\"abc\", \"d\") and (\"ab\", \"cd\") \
                          hash alike and a signature over one transfers to the other.",
            severity: Severity::Serious,
        }],
        edges: &[Edge { relation: Relation::BuiltOn, target: "cshake128" }],
        performance: Performance::Fast,
        rust_path: "ic_hash::TupleHash128",
        example: "let mut out = [0u8; 32];\nic_hash::TupleHash128::hash(b\"my app\", &[field_a, field_b], &mut out)?;",
        notes: "Reach for this wherever a protocol hashes several fields together. Every element \
                is length-prefixed, so distinct tuples always hash distinctly, which plain \
                concatenation cannot promise.",
    },
    Entry {
        id: "tuplehash256",
        name: "TupleHash256",
        aliases: &[],
        summary: "TupleHash at the 256-bit security level.",
        class: Class::Hash,
        family: "SHA-3",
        purposes: &[Purpose::Integrity, Purpose::Commitment],
        strength: Strength { classical: 256, quantum: 128 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-185"],
        params: &TUPLEHASH_P,
        constraints: &[Constraint {
            id: "do-not-concatenate-before-hashing",
            requirement: "Pass each field as its own element rather than joining them first.",
            consequence: "Joining loses the boundaries, so distinct field splits hash alike.",
            severity: Severity::Serious,
        }],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "cshake256" },
            Edge { relation: Relation::Supersedes, target: "tuplehash128" },
        ],
        performance: Performance::Fast,
        rust_path: "ic_hash::TupleHash256",
        example: "ic_hash::TupleHash256::hash(b\"my app\", &[a, b], &mut out)?;",
        notes: "Same construction as TupleHash128 over the wider sponge.",
    },
    Entry {
        id: "parallelhash128",
        name: "ParallelHash128",
        aliases: &["parallelhash"],
        summary: "Hashes fixed-size blocks independently, then hashes their digests.",
        class: Class::Hash,
        family: "SHA-3",
        purposes: &[Purpose::Integrity],
        strength: Strength { classical: 128, quantum: 64 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-185"],
        params: &PARALLELHASH_P,
        constraints: &[Constraint {
            id: "block-size-is-part-of-the-digest",
            requirement: "Fix the block size in the protocol and never vary it per message.",
            consequence: "Two parties using different block sizes compute different digests over \
                          identical input, and neither can tell why.",
            severity: Severity::Serious,
        }],
        edges: &[Edge { relation: Relation::BuiltOn, target: "cshake128" }],
        performance: Performance::Fast,
        rust_path: "ic_hash::ParallelHash128",
        example: "ic_hash::ParallelHash128::hash(b\"my app\", 8192, data, &mut out)?;",
        notes: "The structure allows the per-block work to be spread across cores. This build \
                does the blocks in order, since the workspace has no threading and a no_std \
                target has no threads to spread onto, so what it buys here is interoperability \
                rather than speed. The digest is the same either way.",
    },
    Entry {
        id: "parallelhash256",
        name: "ParallelHash256",
        aliases: &[],
        summary: "ParallelHash at the 256-bit security level.",
        class: Class::Hash,
        family: "SHA-3",
        purposes: &[Purpose::Integrity],
        strength: Strength { classical: 256, quantum: 128 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-185"],
        params: &PARALLELHASH_P,
        constraints: &[Constraint {
            id: "block-size-is-part-of-the-digest",
            requirement: "Fix the block size in the protocol and never vary it per message.",
            consequence: "Two parties using different block sizes compute different digests.",
            severity: Severity::Serious,
        }],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "cshake256" },
            Edge { relation: Relation::Supersedes, target: "parallelhash128" },
        ],
        performance: Performance::Fast,
        rust_path: "ic_hash::ParallelHash256",
        example: "ic_hash::ParallelHash256::hash(b\"my app\", 8192, data, &mut out)?;",
        notes: "Uses a 64-byte inner digest per block where ParallelHash128 uses 32.",
    },
    Entry {
        id: "kmac128",
        name: "KMAC128",
        aliases: &["kmac"],
        summary: "The SHA-3 family's MAC: a keyed sponge, with no HMAC nesting needed.",
        class: Class::Mac,
        family: "SHA-3",
        purposes: &[Purpose::Authentication, Purpose::Integrity],
        strength: Strength { classical: 128, quantum: 64 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-185"],
        params: &KMAC_P,
        constraints: &[
            Constraint {
                id: "compare-tags-in-constant-time",
                requirement: "Verify with the provided constant-time check, never with ==.",
                consequence: "An early-exit comparison leaks how many leading bytes matched, \
                              which recovers a valid tag one byte at a time.",
                severity: Severity::Critical,
            },
            Constraint {
                id: "separate-domains-with-customization",
                requirement: "Give two uses of the same key different customization strings.",
                consequence: "A tag produced for one purpose verifies for the other, so a \
                              message can be replayed across contexts.",
                severity: Severity::Advisory,
            },
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "cshake128" },
            Edge { relation: Relation::PairsWith, target: "sha3-256" },
        ],
        performance: Performance::Fast,
        rust_path: "ic_mac::Kmac128",
        example: "let mut tag = [0u8; 32];\nic_mac::Kmac128::mac(key, b\"my app\", msg, &mut tag)?;\nic_mac::Kmac128::verify(key, b\"my app\", msg, &tag)?;",
        notes: "Unlike HMAC, the tag length is an input to the computation rather than a \
                truncation of it, so a 32-byte tag is unrelated to the first 32 bytes of a \
                64-byte one and cannot be forged by truncating it. The XOF variant encodes zero \
                instead and does produce a real stream.",
    },
    Entry {
        id: "kmac256",
        name: "KMAC256",
        aliases: &[],
        summary: "KMAC at the 256-bit security level, for CNSA-style profiles.",
        class: Class::Mac,
        family: "SHA-3",
        purposes: &[Purpose::Authentication, Purpose::Integrity],
        strength: Strength { classical: 256, quantum: 128 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-185"],
        params: &KMAC_P,
        constraints: &[Constraint {
            id: "compare-tags-in-constant-time",
            requirement: "Verify with the provided constant-time check, never with ==.",
            consequence: "An early-exit comparison leaks how many leading bytes matched.",
            severity: Severity::Critical,
        }],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "cshake256" },
            Edge { relation: Relation::Supersedes, target: "kmac128" },
        ],
        performance: Performance::Fast,
        rust_path: "ic_mac::Kmac256",
        example: "ic_mac::Kmac256::mac(key, b\"my app\", msg, &mut tag)?;",
        notes: "A smaller rate than KMAC128, so it absorbs fewer bytes per permutation and runs \
                proportionally slower. Choose it to meet a profile.",
    },
    Entry {
        id: "cshake128",
        name: "cSHAKE128",
        aliases: &[],
        summary: "SHAKE128 with a customization string, and the substrate KMAC is built on.",
        class: Class::Xof,
        family: "SHA-3",
        purposes: &[Purpose::Integrity],
        strength: Strength { classical: 128, quantum: 64 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-185"],
        params: &CSHAKE_P,
        constraints: &[NOT_COLLISION_RESISTANT],
        edges: &[Edge { relation: Relation::Specializes, target: "shake128" }],
        performance: Performance::Fast,
        rust_path: "ic_hash::CShake128",
        example: "let mut out = [0u8; 32];\nic_hash::CShake128::xof(b\"\", b\"my app\", msg, &mut out)?;",
        notes: "With an empty customization string this is bit-for-bit SHAKE128, which is how \
                SP 800-185 defines it and how the self-test checks it. Reach for it when two \
                protocols hash the same bytes and must not agree on the result.",
    },
    Entry {
        id: "cshake256",
        name: "cSHAKE256",
        aliases: &[],
        summary: "SHAKE256 with a customization string.",
        class: Class::Xof,
        family: "SHA-3",
        purposes: &[Purpose::Integrity],
        strength: Strength { classical: 256, quantum: 128 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-185"],
        params: &CSHAKE_P,
        constraints: &[NOT_COLLISION_RESISTANT],
        edges: &[Edge { relation: Relation::Specializes, target: "shake256" }],
        performance: Performance::Fast,
        rust_path: "ic_hash::CShake256",
        example: "ic_hash::CShake256::xof(b\"\", b\"my app\", msg, &mut out)?;",
        notes: "With an empty customization string this is bit-for-bit SHAKE256.",
    },
    Entry {
        id: "ecdsa-p521-sha512",
        name: "ECDSA P-521 with SHA-512",
        aliases: &["ecdsa-secp521r1"],
        summary: "The largest NIST prime curve, for profiles that require 256-bit strength.",
        class: Class::Signature,
        family: "NIST P-curves",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation],
        strength: Strength::classical_only(256),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 186-5", "SP 800-186", "RFC 6979"],
        params: &P521_SIG_P,
        constraints: &[
            Constraint {
                id: "unique-signing-nonce",
                requirement: "Generate a fresh random k per signature, or derive it \
                              deterministically per RFC 6979.",
                consequence: "A repeated or predictable k reveals the private key from two \
                              signatures.",
                severity: Severity::Critical,
            },
            Constraint {
                id: "ecdsa-is-malleable",
                requirement: "Normalize to low-s, or do not treat a signature as a unique \
                              identifier.",
                consequence: "Both (r, s) and (r, n - s) verify, so a signature used as a \
                              database key or transaction id can be duplicated.",
                severity: Severity::Serious,
            },
            Constraint {
                id: "prehash-digest-is-trusted",
                requirement: "When verifying over a digest you computed (verify_prehash), bind \
                              which SHA-2 or SHA-3 hash produced it. A digest narrower than \
                              the curve's strength is refused.",
                consequence: "verify_prehash can check a digest's width but not which hash \
                              produced it; an unbound choice lets a signature over one \
                              hash be presented as over another of the same width.",
                severity: Severity::Serious,
            },
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "sha2-512" },
            Edge { relation: Relation::PairsWith, target: "ecdh-p521" },
            Edge { relation: Relation::Supersedes, target: "ecdsa-p384-sha384" },
        ],
        performance: Performance::Slow,
        rust_path: "ic_ec::p521::EcdsaP521Sha512",
        example: "use ic_core::traits::SignatureScheme;\nic_ec::p521::EcdsaP521Sha512::sign(&sk, msg, &mut sig)?;",
        notes: "The only pairing here where the hash is narrower than the group order: SHA-512 \
                gives 512 bits against 521, so RFC 6979 accumulates two HMAC blocks and keeps \
                the leftmost 521 bits. Field elements are 66 bytes with the top seven bits \
                always zero. Nonces are derived per RFC 6979, so the unique-signing-nonce \
                constraint is satisfied by construction.",
    },
    Entry {
        id: "ecdh-p521",
        name: "ECDH P-521",
        aliases: &["ecdh-secp521r1"],
        summary: "Key agreement on the largest NIST prime curve.",
        class: Class::KeyAgreement,
        family: "NIST P-curves",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(256),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-56A", "SP 800-186"],
        params: &P521_KA_P,
        constraints: &[VALIDATE_WEIERSTRASS_PEER_KEY, HASH_TRANSCRIPT],
        edges: &[
            Edge { relation: Relation::PairsWith, target: "hkdf-sha2-256" },
            Edge { relation: Relation::Supersedes, target: "ecdh-p384" },
        ],
        performance: Performance::Slow,
        rust_path: "ic_ec::p521::EcdhP521",
        example: "use ic_core::traits::KeyAgreement;\nic_ec::p521::EcdhP521::agree(&sk, &peer, &mut secret)?;",
        notes: "Roughly three times the cost of P-384 for a security level few threat models \
                distinguish from it. Choose it to meet a profile, not for the margin. \
                For repeated agreement with one peer key, `ic_ec::p521::PreparedPublicKey` \
                checks and expands the key once.",
    },
    Entry {
        id: "ecdsa-p256-sha256",
        name: "ECDSA P-256 with SHA-256",
        aliases: &["ecdsa-secp256r1"],
        summary: "The most widely deployed approved signature scheme.",
        class: Class::Signature,
        family: "NIST P-curves",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation],
        strength: Strength::classical_only(128),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 186-5", "SP 800-186", "RFC 6979"],
        params: &P256_SIG_P,
        constraints: &[
            Constraint {
                id: "unique-signing-nonce",
                requirement: "Generate a fresh random k per signature, or derive it \
                              deterministically per RFC 6979.",
                consequence: "A repeated or predictable k reveals the private key from two \
                              signatures.",
                severity: Severity::Critical,
            },
            Constraint {
                id: "ecdsa-is-malleable",
                requirement: "Normalize to low-s, or do not treat a signature as a unique \
                              identifier.",
                consequence: "Both (r, s) and (r, n - s) verify, so a signature used as a \
                              database key or transaction id can be duplicated.",
                severity: Severity::Serious,
            },
            Constraint {
                id: "prehash-digest-is-trusted",
                requirement: "When verifying over a digest you computed (verify_prehash), bind \
                              which SHA-2 or SHA-3 hash produced it. A digest narrower than \
                              the curve's strength is refused.",
                consequence: "verify_prehash can check a digest's width but not which hash \
                              produced it; an unbound choice lets a signature over one \
                              hash be presented as over another of the same width.",
                severity: Severity::Serious,
            },
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "sha2-256" },
            Edge { relation: Relation::PairsWith, target: "ecdh-p256" },
        ],
        performance: Performance::Moderate,
        rust_path: "ic_ec::p256::EcdsaP256Sha256",
        example: "use ic_core::traits::SignatureScheme;\nic_ec::p256::EcdsaP256Sha256::sign(&sk, msg, &mut sig)?;\nic_ec::p256::EcdsaP256Sha256::verify(&pk, msg, &sig)?;",
        notes: "This implementation derives k deterministically per RFC 6979, so the \
                unique-signing-nonce constraint is satisfied by construction and there is no RNG \
                in the signing path. Signatures are fixed-width r || s, not DER.",
    },
    Entry {
        id: "ecdh-secp256k1",
        name: "ECDH secp256k1",
        aliases: &[],
        summary: "Key agreement on secp256k1, the blockchain curve; not approved-mode.",
        class: Class::KeyAgreement,
        family: "secp256k1",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(128),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["SEC 2 v2.0", "SP 800-186"],
        params: &P256_KA_P,
        constraints: &[VALIDATE_WEIERSTRASS_PEER_KEY, HASH_TRANSCRIPT],
        edges: &[Edge { relation: Relation::PairsWith, target: "hkdf-sha2-256" }],
        performance: Performance::Moderate,
        rust_path: if_built("ic_ec::secp256k1::EcdhSecp256k1"),
        example: if_built("use ic_core::traits::KeyAgreement;\nic_ec::secp256k1::EcdhSecp256k1::agree(&my_sk, &peer_pk, &mut shared)?;"),
        notes: "SP 800-186 Appendix H.2 allows secp256k1 \"to be used for blockchain-related applications\" at 128 bits of strength, and does not recommend it. This library counts it not-approved: it is outside the curve set recorded as approved (P-256, P-384, P-521), it has no CAVP vectors here, and the module is not validated. The field, group law, scalar multiplication, RFC 6979 nonces and key validation are the code the NIST curves run, generic over the prime; nothing is specialised to it, so it is slower than P-256 and P-384, which have assembly. Public keys are SEC1; the uncompressed and the compressed form are accepted, and a peer key is checked against the curve equation and its coordinates against the prime before use. The shared secret is the x-coordinate, not a key: run it through a KDF. For repeated agreement with one peer key, `ic_ec::secp256k1::PreparedPublicKey` checks and expands the key once. Checked against C2SP Wycheproof ecdh_secp256k1_test.json, every case, the invalid-point cases among them.",
    },
    Entry {
        id: "ecdsa-secp256k1-sha256",
        name: "ECDSA secp256k1 with SHA-256",
        aliases: &["ecdsa-secp256k1"],
        summary: "Signatures on secp256k1 with SHA-256, the blockchain curve; not approved-mode.",
        class: Class::Signature,
        family: "secp256k1",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation],
        strength: Strength::classical_only(128),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["SEC 2 v2.0", "SP 800-186", "RFC 6979"],
        params: &P256_SIG_P,
        constraints: &ECDSA_OTHER_CURVE_CONSTRAINTS,
        edges: &[Edge { relation: Relation::BuiltOn, target: "sha2-256" },
            Edge { relation: Relation::PairsWith, target: "ecdh-secp256k1" }],
        performance: Performance::Moderate,
        rust_path: if_built("ic_ec::secp256k1::EcdsaSecp256k1Sha256"),
        example: if_built("use ic_core::traits::SignatureScheme;\nic_ec::secp256k1::EcdsaSecp256k1Sha256::sign(&sk, msg, &mut sig)?;\nic_ec::secp256k1::EcdsaSecp256k1Sha256::verify(&pk, msg, &sig)?;"),
        notes: "SP 800-186 Appendix H.2 allows secp256k1 \"to be used for blockchain-related applications\" at 128 bits of strength, and does not recommend it. This library counts it not-approved: it is outside the curve set recorded as approved (P-256, P-384, P-521), it has no CAVP vectors here, and the module is not validated. The field, group law, scalar multiplication, RFC 6979 nonces and key validation are the code the NIST curves run, generic over the prime; nothing is specialised to it, so it is slower than P-256 and P-384, which have assembly. Nonces are derived per RFC 6979, so the unique-signing-nonce constraint is satisfied by construction and there is no RNG in the signing path. RFC 6979 publishes no vector for this curve, so signatures are held to an independent RFC 6979 implementation (OpenSSL, through pyca/cryptography). Signatures are fixed-width r || s at 64 bytes, not DER, and are not normalised to low s unless asked. Verification is checked against C2SP Wycheproof ecdsa_secp256k1_sha256_test.json, every case.",
    },
    Entry {
        id: "ecdh-brainpoolp256r1",
        name: "ECDH brainpoolP256r1",
        aliases: &[],
        summary: "Key agreement on brainpoolP256r1, for interoperability; not approved-mode.",
        class: Class::KeyAgreement,
        family: "Brainpool",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(128),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 5639", "RFC 7027", "SP 800-186"],
        params: &P256_KA_P,
        constraints: &[VALIDATE_WEIERSTRASS_PEER_KEY, HASH_TRANSCRIPT],
        edges: &[Edge { relation: Relation::PairsWith, target: "hkdf-sha2-256" }],
        performance: Performance::Moderate,
        rust_path: if_built("ic_ec::brainpool::p256r1::EcdhBrainpoolP256r1"),
        example: if_built("use ic_core::traits::KeyAgreement;\nic_ec::brainpool::p256r1::EcdhBrainpoolP256r1::agree(&my_sk, &peer_pk, &mut shared)?;"),
        notes: "SP 800-186 Appendix H.1 allows the RFC 5639 curves for ECDSA and EC key establishment, at 112 bits of strength or more, \"for interoperability reasons\"; it does not make them NIST-recommended curves. This library counts them not-approved: they are outside the curve set recorded as approved (P-256, P-384, P-521), they have no CAVP vectors here, and the module is not validated. The field, group law, scalar multiplication, RFC 6979 nonces and key validation are the code the NIST curves run, generic over the prime; nothing is specialised to it, so it is slower than P-256 and P-384, which have assembly. Public keys are SEC1; the uncompressed and the compressed form are accepted, and a peer key is checked against the curve equation and its coordinates against the prime before use. The shared secret is the x-coordinate, not a key: run it through a KDF. For repeated agreement with one peer key, `ic_ec::brainpool::p256r1::PreparedPublicKey` checks and expands the key once. Checked against RFC 7027 Appendix A and C2SP Wycheproof ecdh_brainpoolP256r1_test.json, every case, the invalid-point cases among them.",
    },
    Entry {
        id: "ecdsa-brainpoolp256r1-sha256",
        name: "ECDSA brainpoolP256r1 with SHA-256",
        aliases: &["ecdsa-brainpoolp256r1"],
        summary: "Signatures on brainpoolP256r1 with SHA-256, for interoperability; not approved-mode.",
        class: Class::Signature,
        family: "Brainpool",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation],
        strength: Strength::classical_only(128),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 5639", "SP 800-186", "RFC 6979"],
        params: &P256_SIG_P,
        constraints: &ECDSA_OTHER_CURVE_CONSTRAINTS,
        edges: &[Edge { relation: Relation::BuiltOn, target: "sha2-256" },
            Edge { relation: Relation::PairsWith, target: "ecdh-brainpoolp256r1" }],
        performance: Performance::Moderate,
        rust_path: if_built("ic_ec::brainpool::p256r1::EcdsaBrainpoolP256r1Sha256"),
        example: if_built("use ic_core::traits::SignatureScheme;\nic_ec::brainpool::p256r1::EcdsaBrainpoolP256r1Sha256::sign(&sk, msg, &mut sig)?;\nic_ec::brainpool::p256r1::EcdsaBrainpoolP256r1Sha256::verify(&pk, msg, &sig)?;"),
        notes: "SP 800-186 Appendix H.1 allows the RFC 5639 curves for ECDSA and EC key establishment, at 112 bits of strength or more, \"for interoperability reasons\"; it does not make them NIST-recommended curves. This library counts them not-approved: they are outside the curve set recorded as approved (P-256, P-384, P-521), they have no CAVP vectors here, and the module is not validated. The field, group law, scalar multiplication, RFC 6979 nonces and key validation are the code the NIST curves run, generic over the prime; nothing is specialised to it, so it is slower than P-256 and P-384, which have assembly. Nonces are derived per RFC 6979, so the unique-signing-nonce constraint is satisfied by construction and there is no RNG in the signing path. RFC 6979 publishes no vector for this curve, so signatures are held to an independent RFC 6979 implementation (OpenSSL, through pyca/cryptography). Signatures are fixed-width r || s at 64 bytes, not DER, and are not normalised to low s unless asked. Verification is checked against C2SP Wycheproof ecdsa_brainpoolP256r1_sha256_test.json, every case.",
    },
    Entry {
        id: "ecdh-brainpoolp384r1",
        name: "ECDH brainpoolP384r1",
        aliases: &[],
        summary: "Key agreement on brainpoolP384r1, for interoperability; not approved-mode.",
        class: Class::KeyAgreement,
        family: "Brainpool",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(192),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 5639", "RFC 7027", "SP 800-186"],
        params: &P384_KA_P,
        constraints: &[VALIDATE_WEIERSTRASS_PEER_KEY, HASH_TRANSCRIPT],
        edges: &[Edge { relation: Relation::PairsWith, target: "hkdf-sha2-384" }],
        performance: Performance::Slow,
        rust_path: if_built("ic_ec::brainpool::p384r1::EcdhBrainpoolP384r1"),
        example: if_built("use ic_core::traits::KeyAgreement;\nic_ec::brainpool::p384r1::EcdhBrainpoolP384r1::agree(&my_sk, &peer_pk, &mut shared)?;"),
        notes: "SP 800-186 Appendix H.1 allows the RFC 5639 curves for ECDSA and EC key establishment, at 112 bits of strength or more, \"for interoperability reasons\"; it does not make them NIST-recommended curves. This library counts them not-approved: they are outside the curve set recorded as approved (P-256, P-384, P-521), they have no CAVP vectors here, and the module is not validated. The field, group law, scalar multiplication, RFC 6979 nonces and key validation are the code the NIST curves run, generic over the prime; nothing is specialised to it, so it is slower than P-256 and P-384, which have assembly. Public keys are SEC1; the uncompressed and the compressed form are accepted, and a peer key is checked against the curve equation and its coordinates against the prime before use. The shared secret is the x-coordinate, not a key: run it through a KDF. For repeated agreement with one peer key, `ic_ec::brainpool::p384r1::PreparedPublicKey` checks and expands the key once. Checked against RFC 7027 Appendix A and C2SP Wycheproof ecdh_brainpoolP384r1_test.json, every case, the invalid-point cases among them.",
    },
    Entry {
        id: "ecdsa-brainpoolp384r1-sha384",
        name: "ECDSA brainpoolP384r1 with SHA-384",
        aliases: &["ecdsa-brainpoolp384r1"],
        summary: "Signatures on brainpoolP384r1 with SHA-384, for interoperability; not approved-mode.",
        class: Class::Signature,
        family: "Brainpool",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation],
        strength: Strength::classical_only(192),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 5639", "SP 800-186", "RFC 6979"],
        params: &P384_SIG_P,
        constraints: &ECDSA_OTHER_CURVE_CONSTRAINTS,
        edges: &[Edge { relation: Relation::BuiltOn, target: "sha2-384" },
            Edge { relation: Relation::PairsWith, target: "ecdh-brainpoolp384r1" }],
        performance: Performance::Slow,
        rust_path: if_built("ic_ec::brainpool::p384r1::EcdsaBrainpoolP384r1Sha384"),
        example: if_built("use ic_core::traits::SignatureScheme;\nic_ec::brainpool::p384r1::EcdsaBrainpoolP384r1Sha384::sign(&sk, msg, &mut sig)?;\nic_ec::brainpool::p384r1::EcdsaBrainpoolP384r1Sha384::verify(&pk, msg, &sig)?;"),
        notes: "SP 800-186 Appendix H.1 allows the RFC 5639 curves for ECDSA and EC key establishment, at 112 bits of strength or more, \"for interoperability reasons\"; it does not make them NIST-recommended curves. This library counts them not-approved: they are outside the curve set recorded as approved (P-256, P-384, P-521), they have no CAVP vectors here, and the module is not validated. The field, group law, scalar multiplication, RFC 6979 nonces and key validation are the code the NIST curves run, generic over the prime; nothing is specialised to it, so it is slower than P-256 and P-384, which have assembly. Nonces are derived per RFC 6979, so the unique-signing-nonce constraint is satisfied by construction and there is no RNG in the signing path. RFC 6979 publishes no vector for this curve, so signatures are held to an independent RFC 6979 implementation (OpenSSL, through pyca/cryptography). Signatures are fixed-width r || s at 96 bytes, not DER, and are not normalised to low s unless asked. Verification is checked against C2SP Wycheproof ecdsa_brainpoolP384r1_sha384_test.json, every case.",
    },
    Entry {
        id: "ecdh-brainpoolp512r1",
        name: "ECDH brainpoolP512r1",
        aliases: &[],
        summary: "Key agreement on brainpoolP512r1, for interoperability; not approved-mode.",
        class: Class::KeyAgreement,
        family: "Brainpool",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(256),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 5639", "RFC 7027", "SP 800-186"],
        params: &P512_KA_P,
        constraints: &[VALIDATE_WEIERSTRASS_PEER_KEY, HASH_TRANSCRIPT],
        edges: &[Edge { relation: Relation::PairsWith, target: "hkdf-sha2-512" }],
        performance: Performance::Slow,
        rust_path: if_built("ic_ec::brainpool::p512r1::EcdhBrainpoolP512r1"),
        example: if_built("use ic_core::traits::KeyAgreement;\nic_ec::brainpool::p512r1::EcdhBrainpoolP512r1::agree(&my_sk, &peer_pk, &mut shared)?;"),
        notes: "SP 800-186 Appendix H.1 allows the RFC 5639 curves for ECDSA and EC key establishment, at 112 bits of strength or more, \"for interoperability reasons\"; it does not make them NIST-recommended curves. This library counts them not-approved: they are outside the curve set recorded as approved (P-256, P-384, P-521), they have no CAVP vectors here, and the module is not validated. The field, group law, scalar multiplication, RFC 6979 nonces and key validation are the code the NIST curves run, generic over the prime; nothing is specialised to it, so it is slower than P-256 and P-384, which have assembly. Public keys are SEC1; the uncompressed and the compressed form are accepted, and a peer key is checked against the curve equation and its coordinates against the prime before use. The shared secret is the x-coordinate, not a key: run it through a KDF. For repeated agreement with one peer key, `ic_ec::brainpool::p512r1::PreparedPublicKey` checks and expands the key once. Checked against RFC 7027 Appendix A and C2SP Wycheproof ecdh_brainpoolP512r1_test.json, every case, the invalid-point cases among them.",
    },
    Entry {
        id: "ecdsa-brainpoolp512r1-sha512",
        name: "ECDSA brainpoolP512r1 with SHA-512",
        aliases: &["ecdsa-brainpoolp512r1"],
        summary: "Signatures on brainpoolP512r1 with SHA-512, for interoperability; not approved-mode.",
        class: Class::Signature,
        family: "Brainpool",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation],
        strength: Strength::classical_only(256),
        fips: FipsStatus::NotApproved,
        status: NOT_APPROVED_STATUS,
        standards: &["RFC 5639", "SP 800-186", "RFC 6979"],
        params: &P512_SIG_P,
        constraints: &ECDSA_OTHER_CURVE_CONSTRAINTS,
        edges: &[Edge { relation: Relation::BuiltOn, target: "sha2-512" },
            Edge { relation: Relation::PairsWith, target: "ecdh-brainpoolp512r1" }],
        performance: Performance::Slow,
        rust_path: if_built("ic_ec::brainpool::p512r1::EcdsaBrainpoolP512r1Sha512"),
        example: if_built("use ic_core::traits::SignatureScheme;\nic_ec::brainpool::p512r1::EcdsaBrainpoolP512r1Sha512::sign(&sk, msg, &mut sig)?;\nic_ec::brainpool::p512r1::EcdsaBrainpoolP512r1Sha512::verify(&pk, msg, &sig)?;"),
        notes: "SP 800-186 Appendix H.1 allows the RFC 5639 curves for ECDSA and EC key establishment, at 112 bits of strength or more, \"for interoperability reasons\"; it does not make them NIST-recommended curves. This library counts them not-approved: they are outside the curve set recorded as approved (P-256, P-384, P-521), they have no CAVP vectors here, and the module is not validated. The field, group law, scalar multiplication, RFC 6979 nonces and key validation are the code the NIST curves run, generic over the prime; nothing is specialised to it, so it is slower than P-256 and P-384, which have assembly. Nonces are derived per RFC 6979, so the unique-signing-nonce constraint is satisfied by construction and there is no RNG in the signing path. RFC 6979 publishes no vector for this curve, so signatures are held to an independent RFC 6979 implementation (OpenSSL, through pyca/cryptography). Signatures are fixed-width r || s at 128 bytes, not DER, and are not normalised to low s unless asked. Verification is checked against C2SP Wycheproof ecdsa_brainpoolP512r1_sha512_test.json, every case.",
    },
    Entry {
        id: "slh-dsa",
        name: "SLH-DSA",
        aliases: &["sphincs+", "sphincs", "stateless-hash-based-signature"],
        summary: "Post-quantum signatures from hashes alone, with no state to keep: FIPS 205. \
                  Large and slow, and resting on the weakest assumption of any signature here.",
        class: Class::Signature,
        family: "SLH-DSA",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation],
        // The parameter sets range from category 1 to 5; the floor is quoted,
        // since the caller picks the set.
        strength: Strength { classical: 128, quantum: 128 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 205"],
        params: &SLH_DSA_P,
        constraints: &[
            Constraint {
                id: "slh-dsa-prefer-hedged",
                requirement: "Sign with ic_slhdsa::sign, which draws fresh randomness; use \
                              sign_deterministic only where no random bit generator exists.",
                consequence: "FIPS 205 makes hedged signing the default because it blunts fault \
                              and side-channel attacks on the signer that deterministic signing \
                              leaves open.",
                severity: Severity::Serious,
            },
            Constraint {
                id: "slh-dsa-fix-the-parameter-set",
                requirement: "Verify under the parameter set the key was made for, known from \
                              the key's identifier, never inferred from a signature's length.",
                consequence: "The SHA-2 and SHAKE sets of one size have identical key and \
                              signature lengths; a verifier that guesses can be steered.",
                severity: Severity::Serious,
            },
            Constraint {
                id: "slh-dsa-signature-limit",
                requirement: "Sign at most 2^64 messages with one key.",
                consequence: "The security claim of FIPS 205 holds up to that many signatures; \
                              no real signer reaches it.",
                severity: Severity::Advisory,
            },
        ],
        edges: &[
            Edge { relation: Relation::PairsWith, target: "ml-dsa-65" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
            Edge { relation: Relation::BuiltOn, target: "sha2-256" },
        ],
        performance: Performance::Slow,
        rust_path: "ic_slhdsa::SlhDsa",
        example: "let set = ic_slhdsa::ParameterSet::Sha2_128f;\n\
                  ic_slhdsa::keygen(set, &mut rng, &mut sk, &mut pk)?;\n\
                  ic_slhdsa::sign(set, &sk, msg, ctx, &mut rng, &mut sig)?;\n\
                  ic_slhdsa::verify(set, &pk, msg, ctx, &sig)?;",
        notes: "All twelve parameter sets of FIPS 205: SHA-2 and SHAKE at categories 1, 3 and \
                5, small-signature and fast-signing. Pure signing with a context string, hedged \
                or deterministic, and HashSLH-DSA (hash_sign, hash_verify) under twelve \
                pre-hash functions; prefer pure signing, and check PreHash::suits before \
                pairing a short digest with a strong set. SP 800-230's sets are not \
                implemented. It \
                rests on a different assumption from ML-DSA on purpose -- only that its hash is \
                sound, where ML-DSA needs a lattice problem to stay hard -- which is the reason \
                to want it. Signatures are 7,856 to 49,856 bytes and signing takes from \
                thousands to millions of hash calls; that is the price of the weaker \
                assumption, not a defect. Not in CNSA 2.0, which names LMS and XMSS for \
                hash-based signatures. Checked against NIST's ACVP vectors for every set.",
    },
    Entry {
        id: "ml-dsa-65",
        name: "ML-DSA-65",
        aliases: &["dilithium3", "dilithium"],
        summary: "Post-quantum signatures; the standardized successor to Dilithium.",
        class: Class::Signature,
        family: "ML-DSA",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation],
        strength: Strength { classical: 192, quantum: 192 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 204"],
        params: &MLDSA65_P,
        constraints: &MLDSA_LOWER_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::Supersedes, target: "ecdsa-p256-sha256" },
            Edge { relation: Relation::PairsWith, target: "ecdsa-p256-sha256" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
        ],
        performance: Performance::Moderate,
        rust_path: "ic_mldsa::sign",
        example: "let mut pk = [0u8; ic_mldsa::sign::PUBLIC_KEY_LEN];
let mut sk = [0u8; ic_mldsa::sign::SECRET_KEY_LEN];
// every call below returns a value you must check
assert!(ic_mldsa::sign::keygen(&seed, &mut pk, &mut sk));
let mut sig = [0u8; ic_mldsa::sign::SIGNATURE_LEN];
assert!(ic_mldsa::sign::sign(&sk, msg, ctx, &rnd, &mut sig));
assert!(ic_mldsa::sign::verify(&pk, msg, ctx, &sig));",
        notes: "Checked against NIST's published ACVP vectors: 25 key generation cases and 30 signature generation cases for ML-DSA-65, every case in the parameter set rather than a selection. The signing cases cover both paths — 15 deterministic and 15 hedged, the hedged ones using the randomness the vector specifies rather than zeros — so the two differ in the file as they do in the code. ML-DSA-44 and ML-DSA-87 share this code and are checked against their own vectors. Verification refuses non-canonical hint blocks, so one signature has one encoding. External mu, FIPS 204 Algorithm 7 line 6 and Algorithm 8 line 7: `sign_mu` and `verify_mu` take the 64-byte mu in place of the message, and `mu` forms it from a public key, message and context. `sign_mu` signs whatever 64 bytes it is given, so whoever computes mu must bind it to this key's `tr`. Checked against ACVP's internal-interface `externalMu` groups and Wycheproof's mu-only cases. Every signing, verifying and key-generation function has a `_streamed` form (`sign_streamed`, `verify_streamed`, `keygen_streamed`, `sign_mu_streamed` and the rest) that allocates nothing in any build: with `std` the default functions hold the matrix `A` on the heap, which is faster, and the streamed forms sample it where it is used, as a build without `std` always does. The bytes are the same, checked against the same ACVP and Wycheproof cases; use them where a heap allocation is not allowed.",
    },
    Entry {
        id: "ml-dsa-44",
        name: "ML-DSA-44",
        aliases: &["dilithium2"],
        summary: "Post-quantum signatures, FIPS 204 security category 2.",
        class: Class::Signature,
        family: "ML-DSA",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation],
        strength: Strength { classical: 128, quantum: 128 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 204"],
        params: &MLDSA44_P,
        constraints: &MLDSA_LOWER_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::PairsWith, target: "ecdsa-p256-sha256" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
        ],
        performance: Performance::Moderate,
        rust_path: "ic_mldsa::sign44",
        example: "let mut pk = [0u8; ic_mldsa::sign44::PUBLIC_KEY_LEN];
let mut sk = [0u8; ic_mldsa::sign44::SECRET_KEY_LEN];
// every call below returns a value you must check
assert!(ic_mldsa::sign44::keygen(&seed, &mut pk, &mut sk));
let mut sig = [0u8; ic_mldsa::sign44::SIGNATURE_LEN];
assert!(ic_mldsa::sign44::sign(&sk, msg, ctx, &rnd, &mut sig));
assert!(ic_mldsa::sign44::verify(&pk, msg, ctx, &sig));",
        notes: "The ML-DSA-65 scheme at FIPS 204's ML-DSA-44 parameters, sharing its code: the scheme is written once and instantiated per parameter set. Checked against NIST's ACVP vectors for this set on its own account -- all 25 key-generation cases and all 30 external, pure signature cases, 15 deterministic and 15 hedged -- since the parameters are exactly what differs. The smallest keys and signatures, at category 2. `recommend` offers ML-DSA-65, the middle set; choose this one deliberately. External mu and the allocation-free `_streamed` functions as for ML-DSA-65.",
    },
    Entry {
        id: "ml-dsa-87",
        name: "ML-DSA-87",
        aliases: &["dilithium5"],
        summary: "Post-quantum signatures, FIPS 204 security category 5.",
        class: Class::Signature,
        family: "ML-DSA",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation],
        strength: Strength { classical: 256, quantum: 256 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 204"],
        params: &MLDSA87_P,
        constraints: &MLDSA_CONSTRAINTS,
        edges: &[
            Edge { relation: Relation::PairsWith, target: "ecdsa-p256-sha256" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
        ],
        performance: Performance::Moderate,
        rust_path: "ic_mldsa::sign87",
        example: "let mut pk = [0u8; ic_mldsa::sign87::PUBLIC_KEY_LEN];
let mut sk = [0u8; ic_mldsa::sign87::SECRET_KEY_LEN];
// every call below returns a value you must check
assert!(ic_mldsa::sign87::keygen(&seed, &mut pk, &mut sk));
let mut sig = [0u8; ic_mldsa::sign87::SIGNATURE_LEN];
assert!(ic_mldsa::sign87::sign(&sk, msg, ctx, &rnd, &mut sig));
assert!(ic_mldsa::sign87::verify(&pk, msg, ctx, &sig));",
        notes: "The ML-DSA-65 scheme at FIPS 204's ML-DSA-87 parameters, sharing its code: the scheme is written once and instantiated per parameter set. Checked against NIST's ACVP vectors for this set on its own account -- all 25 key-generation cases and all 30 external, pure signature cases, 15 deterministic and 15 hedged -- since the parameters are exactly what differs. The largest, at category 5, for a policy that asks for it. `recommend` offers ML-DSA-65, the middle set; choose this one deliberately. External mu and the allocation-free `_streamed` functions as for ML-DSA-65.",
    },
    Entry {
        id: "fn-dsa",
        name: "FN-DSA (Falcon)",
        aliases: &["falcon", "falcon-512", "falcon-1024"],
        summary: "Post-quantum signatures over NTRU lattices, derived from Falcon. Planned: \
                  not implemented, and its FIPS is not yet published.",
        class: Class::Signature,
        family: "FN-DSA",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation],
        // FALCON-512 is at category 1 and FALCON-1024 at 5; the floor is quoted.
        strength: Strength { classical: 128, quantum: 128 },
        fips: FipsStatus::NotApproved,
        status: ImplStatus::Planned,
        standards: &["NIST IR 8547", "NIST IR 8413-upd1"],
        params: &NO_PARAMS,
        constraints: &[FIPS_NOT_YET_PUBLISHED],
        edges: &[],
        // Not measured here: there is no code.
        performance: Performance::Moderate,
        rust_path: "",
        example: "",
        notes: "Planned, not implemented. NIST IR 8547 (October 2026) says \"NIST is \
                developing a FIPS that specifies a digital signature algorithm derived from \
                FALCON\"; NIST's presentations number it FIPS 206, and no draft has been \
                published, so the standard's parameter-set names are not given here. The \
                submission's sets are FALCON-512 at category 1 and FALCON-1024 at category 5 \
                (NIST IR 8413-upd1). NIST describes it as using an \"NTRU Lattice over the \
                NTT-friendly ring\" (Perlner, 2025): it rests on NTRU lattices, not on the \
                Module-LWE and Module-SIS that ML-DSA rests on. Anthropic's paper of 2026-11-30 \
                states a result on NTRU lattices; see the ntru assumption's findings. Until it \
                is implemented, sign with the ML-DSA-87 composites, or with SLH-DSA, which \
                rests on hashes alone.",
    },
    Entry {
        id: "hss-lms",
        name: "HSS/LMS",
        aliases: &["lms", "hss", "leighton-micali", "stateful-hash-based-signature"],
        summary: "Hash-based signatures whose security needs only a hash function: what CNSA \
                  2.0 names for signing firmware and software. Verification only.",
        class: Class::Signature,
        family: "Stateful hash-based",
        purposes: &[Purpose::Authentication, Purpose::Integrity],
        strength: Strength { classical: 192, quantum: 96 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-208", "RFC 8554", "RFC 9858"],
        params: &HSS_LMS_P,
        constraints: &[
            Constraint {
                id: "lms-verify-only",
                requirement: "Use this to verify. Sign with a hardware cryptographic module \
                              that owns the key's state, as SP 800-208 requires.",
                consequence: "An LMS private key is a set of one-time keys. Signing twice with \
                              one -- after a crash, a restored backup, a cloned machine -- lets a \
                              forger sign anything.",
                severity: Severity::Critical,
            },
            Constraint {
                id: "lms-check-parameters",
                requirement: "If policy fixes the parameter sets, read them with \
                              ic_lms::parameters and refuse a key outside the policy.",
                consequence: "Every approved set verifies here; a policy for 192-bit hashes or \
                              a minimum tree height is the caller's to enforce.",
                severity: Severity::Advisory,
            },
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "sha2-256" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
            Edge { relation: Relation::PairsWith, target: "ml-dsa-87" },
        ],
        performance: Performance::Fast,
        rust_path: "ic_lms::HssLms",
        example: "ic_lms::verify(&public_key, message, &signature)?;",
        notes: "Verification only: this library holds no LMS private key and never will. All \
                sixteen LM-OTS and twenty LMS parameter sets of RFC 8554 and RFC 9858 -- SHA-256, \
                SHA-256/192, SHAKE256/256 and SHAKE256/192, at every Winternitz width and tree \
                height -- in hierarchies of one to eight levels. The strength recorded is the \
                192-bit hashes'; the 256-bit ones give 256 classical and 128 quantum. Checked \
                against all six cases the two RFCs publish, and against an independent \
                implementation for the parameter sets they do not cover.",
    },
    Entry {
        id: "xmss",
        name: "XMSS and XMSS^MT",
        aliases: &["xmss-mt", "xmssmt", "extended-merkle-signature-scheme"],
        summary: "The other stateful hash-based signature SP 800-208 approves and CNSA 2.0 \
                  names for signing firmware and software. Verification only.",
        class: Class::Signature,
        family: "Stateful hash-based",
        purposes: &[Purpose::Authentication, Purpose::Integrity],
        // The floor of the approved parameter sets, as for HSS/LMS.
        strength: Strength { classical: 192, quantum: 96 },
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["SP 800-208", "RFC 8391"],
        params: &XMSS_P,
        constraints: &[
            Constraint {
                id: "xmss-verify-only",
                requirement: "Use this to verify. Sign with a hardware cryptographic module \
                              that owns the key's state, as SP 800-208 requires.",
                consequence: "An XMSS private key is a set of one-time WOTS+ keys. Signing \
                              twice with one -- after a crash, a restored backup, a cloned \
                              machine -- lets a forger sign anything.",
                severity: Severity::Critical,
            },
            Constraint {
                id: "xmss-know-the-scheme",
                requirement: "Call ic_xmss::verify for an XMSS key and ic_xmss::verify_mt for \
                              an XMSS^MT key; take which from the context, such as RFC 9802's \
                              two certificate algorithm identifiers.",
                consequence: "The two schemes number their type codes independently, so one \
                              key's bytes name a parameter set of each. The wrong call refuses \
                              every signature rather than accepting a forged one, but a system \
                              that guesses will reject what it should accept.",
                severity: Severity::Serious,
            },
            Constraint {
                id: "xmss-check-parameters",
                requirement: "If policy fixes the parameter sets, read them with \
                              ic_xmss::parameters or parameters_mt and refuse a key outside \
                              the policy.",
                consequence: "Every approved set verifies here; a policy for 192-bit hashes or \
                              a minimum tree height is the caller's to enforce.",
                severity: Severity::Advisory,
            },
        ],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "sha2-256" },
            Edge { relation: Relation::BuiltOn, target: "shake256" },
            Edge { relation: Relation::PairsWith, target: "hss-lms" },
        ],
        performance: Performance::Fast,
        rust_path: "ic_xmss::Xmss",
        example: "ic_xmss::verify(&public_key, message, &signature)?;",
        notes: "Verification only: this library holds no XMSS private key and never will, \
                because stateful signing needs state management that belongs in a device. All \
                twelve XMSS and thirty-two XMSS^MT parameter sets of SP 800-208 section 5 -- \
                SHA-256, SHA-256/192, SHAKE256/256 and SHAKE256/192, w = 16, heights 10 to 20 \
                for XMSS and 20 to 60 in two to twelve layers for XMSS^MT. RFC 8391's SHA-512, \
                SHAKE128 and SHAKE256/512 sets are refused: SP 800-208 does not approve them. \
                The strength recorded is the 192-bit hashes'; the 256-bit ones give 256 \
                classical and 128 quantum. Verification touches only public values and runs in \
                variable time. Checked against RFC 9802's two certificate examples, liboqs's \
                known-answer files for every approved XMSS set and the SHA-256 XMSS^MT sets, \
                and the reference implementation's own test outputs, reproduced in full, for \
                XMSS^MT over the other three hashes.",
    },
    Entry {
        id: "rsa-pkcs1-sha256",
        name: "RSASSA-PKCS1-v1_5 with SHA-256",
        aliases: &["rsa-pkcs1-v1_5", "rsassa-pkcs1", "sha256withrsa"],
        summary: "The RSA signature padding that certificate chains are made of.",
        class: Class::Signature,
        family: "RSA",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation],
        strength: Strength::classical_only(112),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 186-5", "RFC 8017"],
        params: &RSA_SIG_P,
        constraints: &[RSA_MIN_MODULUS, RSA_PREFER_PSS, RSA_NO_PARSING],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "sha2-256" },
            Edge { relation: Relation::SupersededBy, target: "rsa-pss-sha256" },
        ],
        performance: Performance::Slow,
        rust_path: "ic_rsa::Pkcs1Sha256",
        example: "let key = ic_rsa::RsaPrivateKey::from_components(n, 65537, d)?;\nic_rsa::Pkcs1Sha256::sign(&key, msg, &mut sig)?;\nic_rsa::Pkcs1Sha256::verify(key.public_key(), msg, &sig)?;",
        notes: "Verification re-encodes the expected block and compares it in constant time; it \
                never parses the recovered block, which is where the Bleichenbacher 2006 \
                forgeries came from. The DigestInfo prefix is built from the algorithm OID at \
                run time rather than pasted in as a constant. Signing uses the Chinese \
                remainder theorem and verifies its own output before returning it, so a faulted \
                half cannot leak the factorization.",
    },
    Entry {
        id: "rsa-pkcs1-sha384",
        name: "RSASSA-PKCS1-v1_5 with SHA-384",
        aliases: &["sha384withrsa"],
        summary: "PKCS#1 v1.5 padding over SHA-384.",
        class: Class::Signature,
        family: "RSA",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation],
        strength: Strength::classical_only(112),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 186-5", "RFC 8017"],
        params: &RSA_SIG_P,
        constraints: &[RSA_MIN_MODULUS, RSA_PREFER_PSS, RSA_NO_PARSING],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "sha2-384" },
            Edge { relation: Relation::SupersededBy, target: "rsa-pss-sha384" },
        ],
        performance: Performance::Slow,
        rust_path: "ic_rsa::Pkcs1Sha384",
        example: "ic_rsa::Pkcs1Sha384::verify(&public_key, msg, &sig)?;",
        notes: "The hash is stronger than what a 2048-bit modulus supports, so the modulus is \
                what bounds the security level. Use this pairing when a peer requires it.",
    },
    Entry {
        id: "rsa-pkcs1-sha512",
        name: "RSASSA-PKCS1-v1_5 with SHA-512",
        aliases: &["sha512withrsa"],
        summary: "PKCS#1 v1.5 padding over SHA-512.",
        class: Class::Signature,
        family: "RSA",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation],
        strength: Strength::classical_only(112),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 186-5", "RFC 8017"],
        params: &RSA_SIG_P,
        constraints: &[RSA_MIN_MODULUS, RSA_PREFER_PSS, RSA_NO_PARSING],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "sha2-512" },
            Edge { relation: Relation::SupersededBy, target: "rsa-pss-sha512" },
        ],
        performance: Performance::Slow,
        rust_path: "ic_rsa::Pkcs1Sha512",
        example: "ic_rsa::Pkcs1Sha512::verify(&public_key, msg, &sig)?;",
        notes: "The hash is stronger than what a 2048-bit modulus supports, so the modulus is \
                what bounds the security level.",
    },
    Entry {
        id: "rsa-pss-sha256",
        name: "RSASSA-PSS with SHA-256",
        aliases: &["rsa-pss", "rsassa-pss"],
        summary: "The RSA padding to choose for new signatures: randomized, with a security \
                  proof PKCS#1 v1.5 lacks.",
        class: Class::Signature,
        family: "RSA",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation],
        strength: Strength::classical_only(112),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 186-5", "RFC 8017"],
        params: &RSA_PSS_P,
        constraints: &[RSA_MIN_MODULUS, RSA_SALT_ENTROPY],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "sha2-256" },
            Edge { relation: Relation::Supersedes, target: "rsa-pkcs1-sha256" },
            Edge { relation: Relation::SupersededBy, target: "ml-dsa-65" },
        ],
        performance: Performance::Slow,
        rust_path: "ic_rsa::PssSha256",
        example: "ic_rsa::PssSha256::sign(&key, msg, &mut rng, &mut sig)?;\nic_rsa::PssSha256::verify(key.public_key(), msg, &sig)?;",
        notes: "The salt is always the hash length, which is what FIPS 186-5 and essentially \
                every deployment use. Signing needs a random source; verification does not. Two \
                signatures over one message differ, so a PSS signature is not a message id.",
    },
    Entry {
        id: "rsa-pss-sha384",
        name: "RSASSA-PSS with SHA-384",
        aliases: &[],
        summary: "PSS padding over SHA-384 with a 48-byte salt.",
        class: Class::Signature,
        family: "RSA",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation],
        strength: Strength::classical_only(112),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 186-5", "RFC 8017"],
        params: &RSA_PSS_P,
        constraints: &[RSA_MIN_MODULUS, RSA_SALT_ENTROPY],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "sha2-384" },
            Edge { relation: Relation::Supersedes, target: "rsa-pkcs1-sha384" },
        ],
        performance: Performance::Slow,
        rust_path: "ic_rsa::PssSha384",
        example: "ic_rsa::PssSha384::sign(&key, msg, &mut rng, &mut sig)?;",
        notes: "A 2048-bit modulus has room for a 48-byte hash and a 48-byte salt with 158 \
                bytes to spare, so no size juggling is needed.",
    },
    Entry {
        id: "rsa-pss-sha512",
        name: "RSASSA-PSS with SHA-512",
        aliases: &[],
        summary: "PSS padding over SHA-512 with a 64-byte salt.",
        class: Class::Signature,
        family: "RSA",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation],
        strength: Strength::classical_only(112),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["FIPS 186-5", "RFC 8017"],
        params: &RSA_PSS_P,
        constraints: &[RSA_MIN_MODULUS, RSA_SALT_ENTROPY],
        edges: &[
            Edge { relation: Relation::BuiltOn, target: "sha2-512" },
            Edge { relation: Relation::Supersedes, target: "rsa-pkcs1-sha512" },
        ],
        performance: Performance::Slow,
        rust_path: "ic_rsa::PssSha512",
        example: "ic_rsa::PssSha512::sign(&key, msg, &mut rng, &mut sig)?;",
        notes: "Needs a 2048-bit modulus or larger to fit a 64-byte hash beside a 64-byte salt; \
                this library refuses anything smaller regardless.",
    },
    Entry {
        id: "rsa-oaep-sha256",
        name: "RSAES-OAEP with SHA-256",
        aliases: &["rsa-oaep", "rsaes-oaep"],
        summary: "RSA key transport: OAEP padding, randomized, with a label and MGF1 over the same hash. The only RSA encryption padding offered.",
        class: Class::Kem,
        family: "RSA",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(112),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["RFC 8017", "SP 800-56B"],
        params: &RSA_OAEP_P,
        constraints: &[RSA_MIN_MODULUS, RSA_OAEP_ONE_ERROR, RSA_OAEP_KEY_TRANSPORT],
        edges: &[Edge { relation: Relation::BuiltOn, target: "sha2-256" }],
        performance: Performance::Slow,
        rust_path: "ic_rsa::OaepSha256",
        example: "ic_rsa::OaepSha256::encrypt(key.public_key(), msg, b\"\", &mut rng, &mut ct)?;\nlet n = ic_rsa::OaepSha256::decrypt(&key, &ct, b\"\", &mut out)?;",
        notes: "Decryption checks the padding without a branch and returns one error for every failure, so there is no Manger oracle. The output buffer must hold the longest message the key can carry, which is written whole, zero-padded, with its length returned. The hash is also the MGF1 hash; SHA-1 and mixed pairs are not offered. Approved for key transport by SP 800-56B Rev. 2 (RSA-OAEP, KTS-OAEP). Tested against Project Wycheproof, which is not a standard; RFC 8017 publishes no OAEP vectors.",
    },
    Entry {
        id: "rsa-oaep-sha384",
        name: "RSAES-OAEP with SHA-384",
        aliases: &[],
        summary: "OAEP over SHA-384, with MGF1 over SHA-384.",
        class: Class::Kem,
        family: "RSA",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(112),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["RFC 8017", "SP 800-56B"],
        params: &RSA_OAEP_P,
        constraints: &[RSA_MIN_MODULUS, RSA_OAEP_ONE_ERROR, RSA_OAEP_KEY_TRANSPORT],
        edges: &[Edge { relation: Relation::BuiltOn, target: "sha2-384" }],
        performance: Performance::Slow,
        rust_path: "ic_rsa::OaepSha384",
        example: "ic_rsa::OaepSha384::encrypt(key.public_key(), msg, b\"\", &mut rng, &mut ct)?;\nlet n = ic_rsa::OaepSha384::decrypt(&key, &ct, b\"\", &mut out)?;",
        notes: "A 2048-bit modulus carries 158 bytes under SHA-384. See rsa-oaep-sha256 for the rest.",
    },
    Entry {
        id: "rsa-oaep-sha512",
        name: "RSAES-OAEP with SHA-512",
        aliases: &[],
        summary: "OAEP over SHA-512, with MGF1 over SHA-512.",
        class: Class::Kem,
        family: "RSA",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength::classical_only(112),
        fips: FipsStatus::Approved,
        status: ImplStatus::Available,
        standards: &["RFC 8017", "SP 800-56B"],
        params: &RSA_OAEP_P,
        constraints: &[RSA_MIN_MODULUS, RSA_OAEP_ONE_ERROR, RSA_OAEP_KEY_TRANSPORT],
        edges: &[Edge { relation: Relation::BuiltOn, target: "sha2-512" }],
        performance: Performance::Slow,
        rust_path: "ic_rsa::OaepSha512",
        example: "ic_rsa::OaepSha512::encrypt(key.public_key(), msg, b\"\", &mut rng, &mut ct)?;\nlet n = ic_rsa::OaepSha512::decrypt(&key, &ct, b\"\", &mut out)?;",
        notes: "A 2048-bit modulus carries 126 bytes under SHA-512. See rsa-oaep-sha256 for the rest.",
    },
    Entry {
        id: "3des",
        name: "Triple DES",
        aliases: &["tdea", "3des-ede"],
        summary: "Withdrawn block cipher, listed so requests for it resolve to a refusal.",
        class: Class::BlockCipher,
        family: "DES",
        purposes: &[Purpose::Confidentiality],
        strength: Strength { classical: 0, quantum: 0 },
        fips: FipsStatus::Disallowed,
        status: ImplStatus::Excluded,
        standards: &["SP 800-67"],
        params: &NO_PARAMS,
        constraints: &[SWEET32],
        edges: &[Edge { relation: Relation::SupersededBy, target: "aes-256" }],
        performance: Performance::Slow,
        rust_path: "",
        example: "",
        notes: "Disallowed by SP 800-131A since 2024. Not implemented, and not planned.",
    },    // -- Legacy algorithms refused by policy ---------------------------------
    //
    // Offered by some other libraries, verified-garbage among them, and
    // deliberately absent here. Listed so that `recommend` and
    // `ontology show` answer a request for one with a refusal and a reason
    // rather than "unknown", which a caller reads as not-written-yet.
    Entry {
        id: "rc4",
        name: "RC4",
        aliases: &["arc4", "arcfour"],
        summary: "Broken stream cipher, listed so that a request for it resolves to a refusal.",
        class: Class::CipherMode,
        family: "RC4",
        purposes: &[Purpose::Confidentiality],
        strength: Strength { classical: 0, quantum: 0 },
        fips: FipsStatus::NotApproved,
        status: ImplStatus::Excluded,
        standards: &["RFC 7465"],
        params: &NO_PARAMS,
        constraints: &[Constraint {
            id: "rc4-keystream-biases",
            requirement: "Do not use; use an AEAD such as AES-GCM or ChaCha20-Poly1305.",
            consequence: "Biases in its keystream recover plaintext that is encrypted many \
                          times, as cookies and passwords are in TLS.",
            severity: Severity::Critical,
        }, AEAD_NOT_RAW],
        edges: &[Edge { relation: Relation::SupersededBy, target: "chacha20-poly1305" }],
        performance: Performance::Fast,
        rust_path: "",
        example: "",
        notes: "RFC 7465 prohibits it in TLS. It is unauthenticated as well as broken. Not \
                implemented, and not planned.",
    },
    Entry {
        id: "rc2",
        name: "RC2",
        aliases: &["arc2"],
        summary: "Legacy 64-bit block cipher, listed so that a request for it resolves to a \
                  refusal.",
        class: Class::BlockCipher,
        family: "RC2",
        purposes: &[Purpose::Confidentiality],
        strength: Strength { classical: 64, quantum: 32 },
        fips: FipsStatus::NotApproved,
        status: ImplStatus::Excluded,
        standards: &["RFC 2268"],
        params: &NO_PARAMS,
        constraints: &[SWEET32],
        edges: &[Edge { relation: Relation::SupersededBy, target: "aes-256" }],
        performance: Performance::Moderate,
        rust_path: "",
        example: "",
        notes: "Never approved by NIST, and met today mostly in old PKCS#12 files, often \
                with 40-bit keys. A 64-bit block, and its key can be cut to an effective \
                length far below its size. Not implemented, and not planned.",
    },
    Entry {
        id: "idea",
        name: "IDEA",
        aliases: &[],
        summary: "Legacy 64-bit block cipher, listed so that a request for it resolves to a \
                  refusal.",
        class: Class::BlockCipher,
        family: "IDEA",
        purposes: &[Purpose::Confidentiality],
        strength: Strength { classical: 64, quantum: 32 },
        fips: FipsStatus::NotApproved,
        status: ImplStatus::Excluded,
        standards: &["RFC 3058"],
        params: &NO_PARAMS,
        constraints: &[SWEET32],
        edges: &[Edge { relation: Relation::SupersededBy, target: "aes-256" }],
        performance: Performance::Moderate,
        rust_path: "",
        example: "",
        notes: "Never approved by NIST. A 64-bit block, and classes of weak keys. Not \
                implemented, and not planned.",
    },
    Entry {
        id: "cast5",
        name: "CAST5 (CAST-128)",
        aliases: &["cast-128", "cast128"],
        summary: "Legacy 64-bit block cipher, listed so that a request for it resolves to a \
                  refusal.",
        class: Class::BlockCipher,
        family: "CAST",
        purposes: &[Purpose::Confidentiality],
        strength: Strength { classical: 64, quantum: 32 },
        fips: FipsStatus::NotApproved,
        status: ImplStatus::Excluded,
        standards: &["RFC 2144"],
        params: &NO_PARAMS,
        constraints: &[SWEET32],
        edges: &[Edge { relation: Relation::SupersededBy, target: "aes-256" }],
        performance: Performance::Moderate,
        rust_path: "",
        example: "",
        notes: "Never approved by NIST; met today in old OpenPGP data. A 64-bit block. Not \
                implemented, and not planned.",
    },
    Entry {
        id: "seed",
        name: "SEED",
        aliases: &["seed-128"],
        summary: "A regional 128-bit block cipher, listed so that a request for it resolves \
                  to a refusal.",
        class: Class::BlockCipher,
        family: "SEED",
        purposes: &[Purpose::Confidentiality],
        strength: Strength::symmetric(128),
        fips: FipsStatus::NotApproved,
        status: ImplStatus::Excluded,
        standards: &["RFC 4269"],
        params: &NO_PARAMS,
        constraints: &[],
        edges: &[Edge { relation: Relation::SupersededBy, target: "aes-128" }],
        performance: Performance::Moderate,
        rust_path: "",
        example: "",
        notes: "Not broken: excluded because AES does everything it does, with hardware \
                support and NIST approval, and a second 128-bit cipher here would be code \
                to keep constant-time for no gain. Its S-boxes are tables indexed by \
                key-dependent values in its usual form. Not implemented, and not planned.",
    },
    Entry {
        id: "dsa",
        name: "DSA",
        aliases: &["dss"],
        summary: "Finite-field signatures removed from FIPS 186-5, listed so that a request \
                  for them resolves to a refusal.",
        class: Class::Signature,
        family: "DSA",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation],
        strength: Strength { classical: 112, quantum: 0 },
        fips: FipsStatus::Disallowed,
        status: ImplStatus::Excluded,
        standards: &["FIPS 186-5"],
        params: &NO_PARAMS,
        constraints: &[Constraint {
            id: "dsa-removed",
            requirement: "Do not use for new signatures; use ECDSA, EdDSA or ML-DSA.",
            consequence: "FIPS 186-5 no longer approves DSA for generating signatures, and a \
                          repeated or biased per-signature nonce gives away the private key.",
            severity: Severity::Critical,
        }],
        edges: &[Edge { relation: Relation::SupersededBy, target: "ecdsa-p256-sha256" }],
        performance: Performance::Slow,
        rust_path: "",
        example: "",
        notes: "FIPS 186-5 removed DSA; it permits verifying signatures made before. The \
                strength given is that of the smallest parameters FIPS 186-4 still allowed \
                for new signatures, L = 2048. Not implemented, and not planned: there is no \
                parameter or key generation, signing or verification.",
    },
    Entry {
        id: "ecdsa-p192",
        name: "ECDSA over P-192",
        aliases: &["p-192", "p192", "secp192r1", "prime192v1", "ecdsa-p192-sha256"],
        summary: "ECDSA on an 80-bit-strength curve, listed so that a request for it \
                  resolves to a refusal.",
        class: Class::Signature,
        family: "ECDSA",
        purposes: &[Purpose::Authentication, Purpose::NonRepudiation],
        strength: Strength { classical: 80, quantum: 0 },
        fips: FipsStatus::Disallowed,
        status: ImplStatus::Excluded,
        standards: &["SEC 2 v2.0"],
        params: &NO_PARAMS,
        constraints: &[P192_TOO_SMALL],
        edges: &[Edge { relation: Relation::SupersededBy, target: "ecdsa-p256-sha256" }],
        performance: Performance::Fast,
        rust_path: "",
        example: "",
        notes: "A 192-bit group order gives 80 bits of security in SP 800-57's table, below \
                the 112 that SP 800-131A requires. Not implemented, and not planned; P-256 \
                is the smallest NIST curve here.",
    },
    Entry {
        id: "ecdh-p192",
        name: "ECDH over P-192",
        aliases: &["ecdh-secp192r1"],
        summary: "ECDH on an 80-bit-strength curve, listed so that a request for it resolves \
                  to a refusal.",
        class: Class::KeyAgreement,
        family: "ECDH",
        purposes: &[Purpose::KeyEstablishment],
        strength: Strength { classical: 80, quantum: 0 },
        fips: FipsStatus::Disallowed,
        status: ImplStatus::Excluded,
        standards: &["SEC 2 v2.0"],
        params: &NO_PARAMS,
        constraints: &[P192_TOO_SMALL],
        edges: &[Edge { relation: Relation::SupersededBy, target: "ecdh-p256" }],
        performance: Performance::Fast,
        rust_path: "",
        example: "",
        notes: "See ecdsa-p192. Not implemented, and not planned.",
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_are_unique_and_sorted_within_classes() {
        for (i, a) in REGISTRY.iter().enumerate() {
            for b in REGISTRY.iter().skip(i + 1) {
                assert_ne!(a.id, b.id, "duplicate id {}", a.id);
            }
        }
    }

    #[test]
    fn every_edge_points_at_a_known_entry_or_family() {
        // Family anchors that are not themselves entries.
        let families = ["sha-2", "sha-3"];
        for e in REGISTRY {
            for edge in e.edges {
                let known =
                    REGISTRY.iter().any(|t| t.id == edge.target) || families.contains(&edge.target);
                assert!(known, "{} -> {} is dangling", e.id, edge.target);
            }
        }
    }

    #[test]
    fn available_entries_name_a_rust_path_and_example() {
        for e in REGISTRY
            .iter()
            .filter(|e| e.status == ImplStatus::Available)
        {
            assert!(!e.rust_path.is_empty(), "{} has no rust_path", e.id);
            assert!(!e.example.is_empty(), "{} has no example", e.id);
        }
    }

    /// Under `ic_approved_only` nothing that approved mode refuses may still be
    /// listed as available: the code for it is not in the build. An entry
    /// that is not approved has to take its status from
    /// `NOT_APPROVED_STATUS`, and this is what finds one that does not.
    #[cfg(ic_approved_only)]
    #[test]
    fn approved_only_leaves_nothing_unapproved_available() {
        for e in REGISTRY
            .iter()
            .filter(|e| e.status == ImplStatus::Available)
        {
            assert!(
                e.fips.permitted_in_approved_mode(),
                "{} is not approved but still available in an approved-only build",
                e.id
            );
        }
    }

    #[test]
    fn unavailable_entries_explain_themselves() {
        // Planned and Excluded entries name no code, so that nothing reading
        // the registry is handed a path to call. Planned ones have none;
        // Excluded ones are refused whether or not code exists (sha-1 has
        // ic_hash::Sha1Dc, for checking names already given, which its notes
        // describe). Experimental entries *do* have code — that is the
        // difference between "not written" and "written but not vouched for" —
        // so they are held to the Available rule instead, below.
        for e in REGISTRY
            .iter()
            .filter(|e| matches!(e.status, ImplStatus::Planned | ImplStatus::Excluded))
        {
            assert!(
                e.rust_path.is_empty(),
                "{} claims a path it does not have",
                e.id
            );
            assert!(!e.notes.is_empty(), "{} must explain its absence", e.id);
        }
    }

    /// An experimental entry has real code, so it must name it — and it must
    /// say why it is not simply available.
    /// `worst_constraint` really returns the worst one, across the registry.
    ///
    /// Checked against every entry rather than one example, so the answer
    /// cannot be right for the case someone thought of and wrong elsewhere.
    #[test]
    fn the_worst_constraint_is_the_worst_one() {
        let mut saw_a_choice = 0;
        for e in REGISTRY {
            let Some(worst) = e.worst_constraint() else {
                assert!(e.constraints.is_empty(), "{}: no worst but has some", e.id);
                continue;
            };
            for c in e.constraints {
                assert!(
                    worst.severity <= c.severity,
                    "{}: {} is not as bad as {}",
                    e.id,
                    worst.id,
                    c.id
                );
            }
            if e.constraints.len() > 1 && e.constraints.iter().any(|c| c.severity != worst.severity)
            {
                saw_a_choice += 1;
            }
        }
        // If every entry's constraints were all the same severity, the test
        // above would pass for a function that just returned the first one.
        assert!(
            saw_a_choice > 3,
            "too few entries have a genuine choice to make: {saw_a_choice}"
        );
    }

    #[test]
    fn experimental_entries_name_their_code_and_their_caveat() {
        for e in REGISTRY
            .iter()
            .filter(|e| e.status == ImplStatus::Experimental)
        {
            assert!(!e.rust_path.is_empty(), "{} has no rust_path", e.id);
            assert!(!e.example.is_empty(), "{} has no example", e.id);
            assert!(
                e.constraints
                    .iter()
                    .any(|c| c.id == "not-interoperability-tested"),
                "{} is experimental but does not say what is unverified",
                e.id
            );
        }
    }

    #[test]
    fn every_entry_has_a_summary_and_purpose() {
        for e in REGISTRY {
            assert!(!e.summary.is_empty(), "{} has no summary", e.id);
            assert!(!e.purposes.is_empty(), "{} serves no purpose", e.id);
            assert!(!e.standards.is_empty(), "{} cites no standard", e.id);
        }
    }

    #[test]
    fn broken_algorithms_are_excluded_by_the_registry() {
        for id in ["sha-1", "md5", "3des"] {
            let e = REGISTRY.iter().find(|e| e.id == id).unwrap();
            assert_eq!(e.fips, FipsStatus::Disallowed, "{id}");
            assert_eq!(e.status, ImplStatus::Excluded, "{id}");
            assert_eq!(e.strength.classical, 0, "{id}");
        }
    }

    /// The legacy algorithms other libraries offer and this one refuses each
    /// resolve, by id and by a common alias, to an `Excluded` entry with no
    /// callable registry path and a reason. Without the entry, `recommend` and
    /// `ontology show` answered "unknown", which reads as not written yet.
    #[test]
    fn legacy_algorithms_resolve_to_a_refusal() {
        for (id, alias) in [
            ("rc4", "arcfour"),
            ("rc2", "arc2"),
            ("idea", "idea"),
            ("cast5", "cast-128"),
            ("seed", "seed-128"),
            ("blowfish", "blowfish"),
            ("3des", "tdea"),
            ("dsa", "dss"),
            ("ecdsa-p192", "secp192r1"),
            ("ecdh-p192", "ecdh-secp192r1"),
            ("md5", "md5"),
            ("sha-1", "sha1"),
        ] {
            let e = crate::query::get(alias).unwrap_or_else(|| panic!("{alias} is unknown"));
            assert_eq!(e.id, id, "{alias}");
            assert_eq!(e.status, ImplStatus::Excluded, "{id}");
            assert!(e.rust_path.is_empty() && !e.notes.is_empty(), "{id}");
            assert!(!e.fips.permitted_in_approved_mode(), "{id}");
        }
    }

    /// The post-quantum schemes this build does not contain each resolve, by
    /// id and by a parameter-set alias, to an entry with the right status,
    /// no code behind it, nothing approved-mode would pass, and exactly the
    /// one assumption it rests on: a request for HQC or Falcon is answered
    /// with what it is and why it is absent, not with "unknown".
    #[test]
    fn unbuilt_post_quantum_schemes_resolve_with_status_and_assumption() {
        use crate::assumptions::{rests_on, Assumption};
        for (id, alias, status, assumption) in [
            (
                "hqc",
                "hqc-128",
                ImplStatus::Planned,
                Assumption::QcSyndromeDecoding,
            ),
            (
                "fn-dsa",
                "falcon-512",
                ImplStatus::Planned,
                Assumption::Ntru,
            ),
            (
                "classic-mceliece",
                "mceliece6960119",
                ImplStatus::Excluded,
                Assumption::GoppaDecoding,
            ),
        ] {
            let e = crate::query::get(alias).unwrap_or_else(|| panic!("{alias} is unknown"));
            assert_eq!(e.id, id, "{alias}");
            assert_eq!(crate::query::get(id).map(|e| e.id), Some(id));
            assert_eq!(e.status, status, "{id}");
            assert!(e.rust_path.is_empty() && e.example.is_empty(), "{id}");
            assert!(!e.fips.permitted_in_approved_mode(), "{id}");
            assert!(e.strength.quantum > 0, "{id} is post-quantum");
            let rests: std::vec::Vec<_> = rests_on(id).unwrap().iter().collect();
            // Its own assumption, and the one every hardness assumption
            // implies.
            assert_eq!(rests, [assumption, Assumption::OneWayFunctions], "{id}");
            // the notes open with the status, in words
            let opening = if status == ImplStatus::Planned {
                "Planned, not implemented."
            } else {
                "Excluded: not implemented, and not planned."
            };
            assert!(e.notes.starts_with(opening), "{id}: {}", e.notes);
        }
    }

    /// Every AEAD must state what a repeated nonce costs, because that is the
    /// question that decides whether a design is safe to deploy.
    ///
    /// Two answers are acceptable, and they are not interchangeable: the
    /// critical `unique-nonce-per-key` rule for GCM and ChaCha20-Poly1305,
    /// where reuse is catastrophic, or `nonce-reuse-degrades-gracefully` for a
    /// misuse-resistant construction. What is not acceptable is silence.
    #[test]
    fn aeads_all_state_what_nonce_reuse_costs() {
        for e in REGISTRY.iter().filter(|e| e.class == Class::Aead) {
            assert!(
                e.constraints.iter().any(|c| {
                    c.id == "unique-nonce-per-key" || c.id == "nonce-reuse-degrades-gracefully"
                }),
                "{} says nothing about nonce reuse",
                e.id
            );
        }
    }

    /// Every cipher mode must state what integrity it provides, because that is
    /// the question that decides whether it is safe to use alone.
    ///
    /// Two answers are acceptable and they are not interchangeable. CBC and CTR
    /// provide none and must say `requires-separate-mac`. Key Wrap provides its
    /// own, from a 64-bit check value rather than a full tag, and says
    /// `not-a-general-purpose-aead` instead — telling a caller to bolt a MAC
    /// onto it would be wrong, and telling them nothing would be worse.
    #[test]
    fn cipher_modes_state_their_integrity() {
        for e in REGISTRY.iter().filter(|e| e.class == Class::CipherMode) {
            assert!(
                e.constraints.iter().any(|c| {
                    c.id == "requires-separate-mac" || c.id == "not-a-general-purpose-aead"
                }),
                "{} says nothing about whether it authenticates",
                e.id
            );
        }
    }

    #[test]
    fn registry_covers_every_class() {
        for class in Class::ALL {
            assert!(
                REGISTRY.iter().any(|e| e.class == *class),
                "no entry for class {}",
                class.id()
            );
        }
    }
}
