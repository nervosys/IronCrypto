//! The hardness assumptions each algorithm rests on.
//!
//! [`Strength`](crate::Strength) says how much work the best *known* attack
//! needs. This module says what that figure is a claim about, so that when a
//! result weakens one assumption -- a better lattice reduction, a structural
//! attack on a curve, a break of a hash's compression function -- an agent can
//! ask which algorithms it touches with one call to [`affected_by`] instead of
//! auditing the registry by hand.
//!
//! Only primitives declare assumptions directly, in [`DIRECT`]. Everything
//! built from them inherits theirs through the registry's
//! [`BuiltOn`](crate::Relation::BuiltOn) and
//! [`Specializes`](crate::Relation::Specializes) edges, so the composition is
//! stated once: PBES2 rests on SHA-2 and AES because the registry says it is
//! built on PBKDF2-HMAC-SHA-256 and AES-CBC, not because a second table says
//! so. A test fails if any entry ends up resting on nothing, unless it is
//! listed in [`UNCONDITIONAL`].
//!
//! The reading is conservative: an entry rests on an assumption if a break of
//! that assumption would affect it under *some* parameter set or suite it
//! offers. HPKE over X25519 lists AES and ChaCha because it offers both AEADs,
//! not because one message uses both.

use crate::{Entry, Relation, REGISTRY};

/// A hardness assumption: a problem believed hard, or a primitive believed to
/// behave as an ideal object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Assumption {
    /// The RSA problem, and through it integer factorization.
    Rsa,
    /// Discrete logarithms, and the Diffie-Hellman problems, on elliptic
    /// curves: the NIST P-curves and Curve25519.
    EcDiscreteLog,
    /// Module learning with errors (FIPS 203 and 204).
    ModuleLwe,
    /// Module short integer solution, in its self-target form (FIPS 204).
    ModuleSis,
    /// AES as a pseudorandom permutation.
    Aes,
    /// The ChaCha permutation as a pseudorandom function.
    ChaCha,
    /// The Salsa20 core, as scrypt uses it.
    Salsa20,
    /// The SHA-2 compression functions: collision, preimage and PRF security.
    Sha2,
    /// The Keccak-f permutation behind SHA-3, SHAKE and cSHAKE.
    Keccak,
    /// The BLAKE2 compression function, which BLAKE3 reuses with fewer rounds.
    Blake2,
    /// SHA-1's compression function. Collisions are already practical.
    Sha1,
    /// MD5's compression function. Collisions are already practical.
    Md5,
    /// Blowfish as a pseudorandom permutation, as bcrypt uses it.
    Blowfish,
    /// DES as a pseudorandom permutation, for 3DES.
    Des,
    /// Discrete logarithms and the Diffie-Hellman problems in prime fields:
    /// the safe-prime groups of RFC 7919, and DSA's prime-order subgroups.
    FfDiscreteLog,
    /// RC4's keystream as a pseudorandom generator. Already broken: its biases are
    /// practical. For the refused `rc4` entry.
    Rc4,
    /// RC2 as a pseudorandom permutation. For the refused `rc2` entry.
    Rc2,
    /// IDEA as a pseudorandom permutation. For the refused `idea` entry.
    Idea,
    /// CAST-128 as a pseudorandom permutation. For the refused `cast5` entry.
    Cast5,
    /// SEED as a pseudorandom permutation. For the refused `seed` entry.
    Seed,
    /// NTRU lattices: recovering a short key from an NTRU public key, and
    /// short integer solutions over NTRU lattices. For the planned `fn-dsa`
    /// entry; nothing implemented rests on it.
    Ntru,
    /// Plain learning with errors, over an unstructured matrix. For
    /// FrodoKEM: the implemented `frodokem-1344-shake` and
    /// `frodokem-1344-aes`, which are never recommended, and the planned
    /// `frodokem` entry for the smaller sets.
    Lwe,
    /// Syndrome decoding of quasi-cyclic codes in the Hamming metric. For the
    /// planned `hqc` entry; nothing implemented rests on it.
    QcSyndromeDecoding,
    /// Decoding binary Goppa codes, and telling their generator matrices from
    /// random. For the refused `classic-mceliece` entry.
    GoppaDecoding,
}

impl Assumption {
    /// Every variant, in declaration order.
    pub const ALL: &'static [Assumption] = &[
        Assumption::Rsa,
        Assumption::EcDiscreteLog,
        Assumption::ModuleLwe,
        Assumption::ModuleSis,
        Assumption::Aes,
        Assumption::ChaCha,
        Assumption::Salsa20,
        Assumption::Sha2,
        Assumption::Keccak,
        Assumption::Blake2,
        Assumption::Sha1,
        Assumption::Md5,
        Assumption::Blowfish,
        Assumption::Des,
        Assumption::FfDiscreteLog,
        Assumption::Rc4,
        Assumption::Rc2,
        Assumption::Idea,
        Assumption::Cast5,
        Assumption::Seed,
        Assumption::Ntru,
        Assumption::Lwe,
        Assumption::QcSyndromeDecoding,
        Assumption::GoppaDecoding,
    ];

    /// Stable kebab-case identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Assumption::Rsa => "rsa",
            Assumption::EcDiscreteLog => "ec-discrete-log",
            Assumption::ModuleLwe => "module-lwe",
            Assumption::ModuleSis => "module-sis",
            Assumption::Aes => "aes",
            Assumption::ChaCha => "chacha",
            Assumption::Salsa20 => "salsa20",
            Assumption::Sha2 => "sha-2",
            Assumption::Keccak => "keccak",
            Assumption::Blake2 => "blake2",
            Assumption::Sha1 => "sha-1",
            Assumption::Md5 => "md5",
            Assumption::Blowfish => "blowfish",
            Assumption::Des => "des",
            Assumption::Rc4 => "rc4",
            Assumption::Rc2 => "rc2",
            Assumption::Idea => "idea",
            Assumption::Cast5 => "cast5",
            Assumption::Seed => "seed",
            Assumption::FfDiscreteLog => "ff-discrete-log",
            Assumption::Ntru => "ntru",
            Assumption::Lwe => "lwe",
            Assumption::QcSyndromeDecoding => "qc-syndrome-decoding",
            Assumption::GoppaDecoding => "goppa-decoding",
        }
    }

    /// One sentence on what is assumed.
    pub const fn summary(self) -> &'static str {
        match self {
            Assumption::Rsa => "Inverting RSA without the private key, and so factoring, is infeasible.",
            Assumption::EcDiscreteLog => {
                "Discrete logarithms and the Diffie-Hellman problems on the P-curves and Curve25519 are infeasible."
            }
            Assumption::ModuleLwe => "Module-LWE is hard for the FIPS 203 and 204 parameter sets.",
            Assumption::ModuleSis => "Self-target Module-SIS is hard for the FIPS 204 parameter sets.",
            Assumption::Aes => "AES is indistinguishable from a random permutation.",
            Assumption::ChaCha => "The ChaCha20 block function is indistinguishable from a random function.",
            Assumption::Salsa20 => "The Salsa20/8 core mixes as scrypt requires.",
            Assumption::Sha2 => "The SHA-2 compression functions resist collisions and preimages and act as PRFs.",
            Assumption::Keccak => "The Keccak-f[1600] permutation behaves as a random permutation in the sponge.",
            Assumption::Blake2 => "The BLAKE2 compression function resists collisions and preimages.",
            Assumption::Sha1 => "SHA-1 resists preimages; its collision resistance is already broken.",
            Assumption::Md5 => "MD5 resists preimages; its collision resistance is already broken.",
            Assumption::Blowfish => "Blowfish is indistinguishable from a random permutation.",
            Assumption::Des => "DES is indistinguishable from a random permutation, so 3DES is too.",
            Assumption::Rc4 => "RC4 keeps its key from its output; its keystream is already distinguishable from random.",
            Assumption::Rc2 => "RC2 is indistinguishable from a random permutation.",
            Assumption::Idea => "IDEA is indistinguishable from a random permutation.",
            Assumption::Cast5 => "CAST-128 is indistinguishable from a random permutation.",
            Assumption::Seed => "SEED is indistinguishable from a random permutation.",
            Assumption::FfDiscreteLog => {
                "Discrete logarithms and the Diffie-Hellman problems in prime-field groups, the RFC 7919 safe-prime groups and DSA's subgroups, are infeasible."
            }
            Assumption::Ntru => {
                "Recovering a short NTRU key from its public key, and finding short integer solutions over NTRU lattices, are infeasible."
            }
            Assumption::Lwe => "Learning with errors over an unstructured matrix is hard.",
            Assumption::QcSyndromeDecoding => {
                "Syndrome decoding of random quasi-cyclic codes in the Hamming metric is infeasible."
            }
            Assumption::GoppaDecoding => {
                "Decoding a binary Goppa code without its secret structure is infeasible, and its generator matrix looks random."
            }
        }
    }

    /// Published results that bear on the assumption, oldest first: what
    /// each shows, and whether it reaches a parameter set this library
    /// implements. Empty where nothing is recorded, which is not a claim
    /// that nothing has been published.
    pub const fn findings(self) -> &'static [Finding] {
        match self {
            Assumption::Rsa | Assumption::EcDiscreteLog | Assumption::FfDiscreteLog => {
                &[CLASSICAL_PK_2026_12_02]
            }
            Assumption::ModuleLwe => &[MODULE_LWE_2026_11_30, LATTICE_GOV_STATEMENT_2026_12_02],
            Assumption::ModuleSis => &[MODULE_SIS_2026_11_30, LATTICE_GOV_STATEMENT_2026_12_02],
            Assumption::Ntru => &[NTRU_2026_11_30],
            _ => &[],
        }
    }

    /// The variant with this identifier.
    pub fn from_id(id: &str) -> Option<Assumption> {
        Assumption::ALL.iter().copied().find(|a| a.id() == id)
    }

    /// This assumption's bit in the mask [`Assumptions::bits`] returns.
    ///
    /// Positions follow declaration order and may change between releases:
    /// keep a mask in memory, not on disk.
    pub const fn bit(self) -> u32 {
        1 << (self as u32)
    }
}

/// A published result bearing on an assumption.
#[derive(Debug, Clone, Copy)]
pub struct Finding {
    /// When it was published, as `YYYY-MM-DD`.
    pub date: &'static str,
    /// What it shows, and how far it reaches.
    pub summary: &'static str,
    /// Whether it reaches a parameter set this library implements. A result
    /// that does not may still be the reason to prefer a larger one.
    pub reaches_implemented_parameters: bool,
    /// Where to read it, and the response to it this library follows.
    pub sources: &'static [&'static str],
}

/// The sources for the two findings of 2026-11-30, pinned.
///
/// 1. The paper: Anthropic, "Galactic quasi-polynomial quantum algorithms for
///    integral and module lattices", November 2026, as
///    `lattices/papers/01-quasi-polynomial-quantum-algorithms.pdf` at
///    anthropics/formal-math commit
///    `487d55985d80f85f6b749248c513ec43eae38336`, the merge of pull request
///    #66 into `main` on 2026-11-30; SHA-256
///    `7b71950d47bea41760b3e32908c7f90f470074d2d8e289c5daec01c139559b22`
///    (2,777,948 bytes).
/// 2. Its Lean 4 formalization, `lattices/` at the same commit. The tree is
///    identical at 44431b0, the one commit that added it, and at 6bb031d, the
///    repository's head on 2026-12-02. Lean `v4.34.1`; Mathlib at
///    `d13f23b723b8a846827a245b89c10fc7d3f11612`. No `axiom` is declared and
///    `native_decide` is not used; `sorry` appears only in `Challenge/`, the
///    statement files the checker compares against, by design. The quantum
///    machine (a classical register machine controlling qubits, Knill's QRAM,
///    six gates) is a trusted definition in `CryptoDefs/Foundations.lean`,
///    not an axiom. Pushes and pull requests do not run the proof check; it
///    was run by hand at 487d559, GitHub Actions run 46534464019, and all
///    four `lattices` jobs passed.
///
///    The bounds quoted in the summaries are in
///    `lattices/PaperDefs/P01/Cases.lean`: Module-SIS at lines 458-465;
///    square search Module-LWE at 491-499, quantified over all large powers
///    of two with no numeric threshold; ML-KEM-like key recovery from
///    `n >= 2^29` at 513; ML-KEM-like message recovery and ML-DSA-like `s1`
///    recovery from `n >= 2^30` at 525 and 542. These are where the formal
///    statements are proved to hold, not lower bounds; `docs/departures.md`
///    line 17 records that the paper leaves them unnamed, and the paper says
///    "for all sufficiently large n" (p. 77).
/// 3. The Cryptography Incident Review Group, "Initial Assessment of
///    Anthropic's Findings on Lattice Cryptography", 2026-11-30, and its first
///    Wayback capture (HTML SHA-256
///    `778ea625971b4ceaa59a18072444ffb51cb2b8be9d392f3a7887330b84177246`,
///    the same bytes in two later captures).
/// 4. alphaXiv's page for the paper: a convenience link, unpinned, that
///    mirrors the PDF above.
const LATTICE_2026_11_30_SOURCES: &[&str] = &[
    "https://github.com/anthropics/formal-math/blob/487d55985d80f85f6b749248c513ec43eae38336/lattices/papers/01-quasi-polynomial-quantum-algorithms.pdf",
    "https://github.com/anthropics/formal-math/tree/487d55985d80f85f6b749248c513ec43eae38336/lattices",
    "https://cirg.org/statements/1/",
    "https://web.archive.org/web/20261130231515/https://cirg.org/statements/1/",
    "https://www.alphaxiv.org/abs/2611.quantum-algorithms-module-lattices",
];

const MODULE_LWE_2026_11_30: Finding = Finding {
    date: "2026-11-30",
    summary: "Galactic quasi-polynomial quantum algorithms for integral and module lattices \
              (Anthropic, November 2026), formalized in Lean: for module lattices of \
              polylogarithmic rank over power-of-two cyclotomic rings, a quantum algorithm \
              solves random instances of search Module-LWE with short secret and error, for \
              suitable moduli of polynomial size, in time quasi-polynomial in the ring degree. \
              The bounds are asymptotic, and the general theorem names no threshold. The \
              formalization makes the paper's ML-KEM-like and ML-DSA-like parameter families \
              concrete and proves its statements from a ring degree of 2^29 for key recovery, \
              and of 2^30 for message recovery and for recovery of s1 from an ML-DSA-like public \
              key, with the modulus scaled to at least 13n or 32736n. Those are where the \
              statements are proved to hold, not lower bounds: the paper says \"for all \
              sufficiently large n\". FIPS 203 and 204 fix the degree at 256, and the authors \
              state that the algorithms are not practical for the parameter sets of ML-KEM and \
              ML-DSA. CIRG reports that \"Anthropic said it found no improvement in classical \
              (non-quantum) attacks\"; separate recent classical, slightly subexponential \
              attacks on structured lattices exist (the paper, pp. 52 and 78-79; CIRG's \
              footnote 1). CIRG puts the attack's cost for ML-KEM-512 and ML-DSA-44 far above \
              2^1000 quantum operations and expects the attack to be improved. It recommends \
              continuing the transition to post-quantum cryptography and the highest security \
              level each application can support, which helps because, in its footnote 3, the \
              speed-up grows with the ring degree while the standards scale security by rank \
              at degree 256. It encourages hybrids that combine schemes based on different \
              mathematical foundations, and recommends agile systems. This library answers post-quantum requests at category \
              5 with hybrids of ML-KEM and an elliptic curve, and ic_fips::disable_assumption \
              cuts off an assumption at run time.",
    reaches_implemented_parameters: false,
    sources: LATTICE_2026_11_30_SOURCES,
};

const NSA_ONCD_CISA_2026_12_02_SOURCES: &[&str] = &[
    "https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/",
    "https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/",
];

const CLASSICAL_PK_2026_12_02: Finding = Finding {
    date: "2026-12-02",
    summary: "NSA advised National Security Systems owners, operators and vendors to immediately \
              accelerate the transition to post-quantum cryptography and to prioritize CNSA 2.0, \
              citing disclosures by frontier SI companies of recent discoveries that impact the \
              security of some cryptographic systems currently in use, which it did not identify. \
              Its listed actions include inventorying cryptographic dependencies, prioritizing \
              quantum-resistant firmware signatures and hardware roots of trust, and ensuring \
              systems support cryptographic agility. In a joint statement ONCD, NSA and CISA \
              assessed that recent SI advances do not present an immediate and widespread threat \
              to that cryptography, and urged industry and government to expeditiously upgrade.",
    reaches_implemented_parameters: false,
    sources: NSA_ONCD_CISA_2026_12_02_SOURCES,
};

const LATTICE_GOV_STATEMENT_2026_12_02: Finding = Finding {
    date: "2026-12-02",
    summary: "Neither NSA's 2026-12-02 press release nor the ONCD, NSA and CISA joint statement \
              names the cryptographic systems that the disclosed discoveries affect, and nothing \
              in them is specific to module lattices. Recorded here because NSA's direction is \
              CNSA 2.0, whose key establishment and signatures (ML-KEM-1024 and ML-DSA-87, per \
              NSA's 2022 CNSA 2.0 announcement) rest on this assumption; the joint statement \
              assessed no immediate and widespread threat.",
    reaches_implemented_parameters: false,
    sources: NSA_ONCD_CISA_2026_12_02_SOURCES,
};

const MODULE_SIS_2026_11_30: Finding = Finding {
    date: "2026-11-30",
    summary: "The same paper: a quantum algorithm finds a nonzero kernel vector of norm at most \
              m * n * q^(rows/m), a factor sqrt(mn) above Minkowski's bound, for every \
              Module-SIS matrix with more columns than rows, in time 2^(O(m^8 log^2 n)) for m \
              columns over a ring of power-of-two degree n of at least 32 and moduli q up to \
              2^n above that norm bound. The bound is asymptotic, with an unstated constant. \
              The paper states that \"The Module-SIS parameters of ML-DSA are not treated.\" \
              (p. 50), and that the algorithms are not practical for ML-DSA's parameter sets. \
              CIRG reports that \"Anthropic said it found no improvement in classical \
              (non-quantum) attacks\"; separate recent classical, slightly subexponential \
              attacks on structured lattices exist (the paper, p. 52; CIRG's footnote 1). CIRG \
              recommends the highest security level each application can support and \
              encourages hybrids that combine schemes based on different mathematical \
              foundations. This library answers post-quantum signing at category 5 with the \
              ML-DSA-87 + Ed448 composite (under FIPS, ML-DSA-87 beside ECDSA on P-384), and \
              offers SLH-DSA, which rests on no lattice.",
    reaches_implemented_parameters: false,
    sources: LATTICE_2026_11_30_SOURCES,
};

const NTRU_2026_11_30: Finding = Finding {
    date: "2026-11-30",
    summary: "The same paper reports a result on NTRU in its abstract: \"and for NTRU lattices \
              modulo q with a key of norm below √q we find the densest rank-one submodule, which \
              contains the key.\" The abstract also says: \"The algorithms are galactic: the \
              bounds on their running times are asymptotic,\" (quoted to its first comma). \
              Recorded here for what it bears on, not for what it breaks: no algorithm \
              implemented in this library rests on NTRU lattices. FN-DSA, the one entry that \
              does, is planned and not implemented.",
    reaches_implemented_parameters: false,
    sources: LATTICE_2026_11_30_SOURCES,
};

/// The assumptions primitives declare themselves. Entries not listed here
/// inherit theirs through their edges.
pub static DIRECT: &[(&str, &[Assumption])] = &[
    // hashes and XOFs
    ("sha2-224", &[Assumption::Sha2]),
    ("sha2-256", &[Assumption::Sha2]),
    ("sha2-384", &[Assumption::Sha2]),
    ("sha2-512", &[Assumption::Sha2]),
    ("sha2-512-224", &[Assumption::Sha2]),
    ("sha2-512-256", &[Assumption::Sha2]),
    ("sha3-224", &[Assumption::Keccak]),
    ("sha3-256", &[Assumption::Keccak]),
    ("sha3-384", &[Assumption::Keccak]),
    ("sha3-512", &[Assumption::Keccak]),
    ("shake128", &[Assumption::Keccak]),
    ("shake256", &[Assumption::Keccak]),
    ("sha-1", &[Assumption::Sha1]),
    ("md5", &[Assumption::Md5]),
    ("blake2b", &[Assumption::Blake2]),
    ("blake2s", &[Assumption::Blake2]),
    ("salsa20-8-core", &[Assumption::Salsa20]),
    // block ciphers, and the modes the registry does not build on one
    ("aes-128", &[Assumption::Aes]),
    ("aes-192", &[Assumption::Aes]),
    ("aes-256", &[Assumption::Aes]),
    ("aes-cbc", &[Assumption::Aes]),
    ("aes-ctr", &[Assumption::Aes]),
    ("blowfish", &[Assumption::Blowfish]),
    ("3des", &[Assumption::Des]),
    // the legacy ciphers the registry lists only to refuse
    ("rc4", &[Assumption::Rc4]),
    ("rc2", &[Assumption::Rc2]),
    ("idea", &[Assumption::Idea]),
    ("cast5", &[Assumption::Cast5]),
    ("seed", &[Assumption::Seed]),
    // ChaCha: the registry has no entry for the bare cipher
    ("chacha20-poly1305", &[Assumption::ChaCha]),
    ("hchacha20", &[Assumption::ChaCha]),
    // elliptic curves
    ("x25519", &[Assumption::EcDiscreteLog]),
    ("x448", &[Assumption::EcDiscreteLog]),
    ("ed25519", &[Assumption::EcDiscreteLog]),
    ("ed448", &[Assumption::EcDiscreteLog]),
    ("ecdh-p256", &[Assumption::EcDiscreteLog]),
    ("ecdh-p384", &[Assumption::EcDiscreteLog]),
    ("ecdh-p521", &[Assumption::EcDiscreteLog]),
    ("ecdsa-p256-sha256", &[Assumption::EcDiscreteLog]),
    ("ecdsa-p384-sha384", &[Assumption::EcDiscreteLog]),
    ("ecdsa-p521-sha512", &[Assumption::EcDiscreteLog]),
    ("ecdsa-p192", &[Assumption::EcDiscreteLog]),
    ("ecdh-p192", &[Assumption::EcDiscreteLog]),
    ("ecdh-secp256k1", &[Assumption::EcDiscreteLog]),
    ("ecdsa-secp256k1-sha256", &[Assumption::EcDiscreteLog]),
    ("ecdh-brainpoolp256r1", &[Assumption::EcDiscreteLog]),
    ("ecdsa-brainpoolp256r1-sha256", &[Assumption::EcDiscreteLog]),
    ("ecdh-brainpoolp384r1", &[Assumption::EcDiscreteLog]),
    ("ecdsa-brainpoolp384r1-sha384", &[Assumption::EcDiscreteLog]),
    ("ecdh-brainpoolp512r1", &[Assumption::EcDiscreteLog]),
    ("ecdsa-brainpoolp512r1-sha512", &[Assumption::EcDiscreteLog]),
    // the OPRF's one-more-gap Diffie-Hellman is a P-256 assumption
    ("oprf-p256-sha256", &[Assumption::EcDiscreteLog]),
    // lattices
    ("ml-kem-512", &[Assumption::ModuleLwe]),
    ("ml-kem-768", &[Assumption::ModuleLwe]),
    ("ml-kem-1024", &[Assumption::ModuleLwe]),
    ("ml-dsa-44", &[Assumption::ModuleLwe, Assumption::ModuleSis]),
    ("ml-dsa-65", &[Assumption::ModuleLwe, Assumption::ModuleSis]),
    ("ml-dsa-87", &[Assumption::ModuleLwe, Assumption::ModuleSis]),
    // the post-quantum schemes the registry lists without implementing
    ("fn-dsa", &[Assumption::Ntru]),
    ("frodokem", &[Assumption::Lwe]),
    ("frodokem-1344-shake", &[Assumption::Lwe]),
    ("frodokem-1344-aes", &[Assumption::Lwe]),
    ("hqc", &[Assumption::QcSyndromeDecoding]),
    ("classic-mceliece", &[Assumption::GoppaDecoding]),
    // RSA
    ("rsa-pkcs1-sha256", &[Assumption::Rsa]),
    ("rsa-pkcs1-sha384", &[Assumption::Rsa]),
    ("rsa-pkcs1-sha512", &[Assumption::Rsa]),
    ("rsa-pss-sha256", &[Assumption::Rsa]),
    ("rsa-pss-sha384", &[Assumption::Rsa]),
    ("rsa-pss-sha512", &[Assumption::Rsa]),
    ("rsa-oaep-sha256", &[Assumption::Rsa]),
    ("rsa-oaep-sha384", &[Assumption::Rsa]),
    ("rsa-oaep-sha512", &[Assumption::Rsa]),
    // finite-field Diffie-Hellman
    ("ffdhe2048", &[Assumption::FfDiscreteLog]),
    ("ffdhe3072", &[Assumption::FfDiscreteLog]),
    ("ffdhe4096", &[Assumption::FfDiscreteLog]),
    ("ffdhe6144", &[Assumption::FfDiscreteLog]),
    ("ffdhe8192", &[Assumption::FfDiscreteLog]),
    ("dsa", &[Assumption::FfDiscreteLog]),
    // OPAQUE only pairs with its key stretching function in the registry, but
    // a real one is required (opaque-real-ksf): Argon2id rests on BLAKE2, and
    // scrypt on Salsa20 and SHA-2, which the HKDF edge already brings
    (
        "opaque-3dh-p256",
        &[Assumption::Blake2, Assumption::Salsa20],
    ),
];

/// Entries whose security assumes no hard problem: Poly1305 with a one-time
/// key, and Shamir's scheme over GF(2^8). Each is secure against an unbounded
/// adversary, so no result about hardness can touch it.
pub static UNCONDITIONAL: &[&str] = &["poly1305", "shamir-gf256"];

/// A set of assumptions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Assumptions(u32);

impl Assumptions {
    /// The empty set.
    pub const EMPTY: Assumptions = Assumptions(0);

    /// The set with `a` added.
    pub const fn with(self, a: Assumption) -> Assumptions {
        Assumptions(self.0 | a.bit())
    }

    /// The members of both sets.
    pub const fn union(self, other: Assumptions) -> Assumptions {
        Assumptions(self.0 | other.0)
    }

    /// Whether the two sets share a member.
    pub const fn intersects(self, other: Assumptions) -> bool {
        self.0 & other.0 != 0
    }

    /// The first member of `self` that is also in `other`.
    pub fn first_in(self, other: Assumptions) -> Option<Assumption> {
        Assumptions(self.0 & other.0).iter().next()
    }

    /// The set as a bit mask, for keeping in an atomic. See [`Assumption::bit`].
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// The set a mask from [`bits`](Self::bits) stands for.
    pub const fn from_bits(bits: u32) -> Assumptions {
        Assumptions(bits)
    }

    /// Whether the set contains `a`.
    pub const fn contains(self, a: Assumption) -> bool {
        self.0 & a.bit() != 0
    }

    /// Whether the set is empty.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The members, in [`Assumption::ALL`] order.
    pub fn iter(self) -> impl Iterator<Item = Assumption> {
        Assumption::ALL
            .iter()
            .copied()
            .filter(move |a| self.contains(*a))
    }
}

/// The assumptions `id` itself declares, without inheritance.
pub fn direct(id: &str) -> &'static [Assumption] {
    DIRECT
        .iter()
        .find(|(e, _)| *e == id)
        .map(|(_, a)| *a)
        .unwrap_or(&[])
}

/// Deep enough for any chain in the registry; a cycle stops here instead of
/// recursing forever, and a test checks the registry never gets this deep.
const MAX_DEPTH: usize = 8;

fn collect(id: &str, depth: usize) -> u32 {
    let mut bits = direct(id).iter().fold(0, |m, a| m | a.bit());
    if depth == 0 {
        return bits;
    }
    if let Some(e) = REGISTRY.iter().find(|e| e.id == id) {
        for edge in e.edges {
            if matches!(edge.relation, Relation::BuiltOn | Relation::Specializes) {
                bits |= collect(edge.target, depth - 1);
            }
        }
    }
    bits
}

/// Every assumption the algorithm `name` rests on: its own and, through its
/// [`BuiltOn`](Relation::BuiltOn) and [`Specializes`](Relation::Specializes)
/// edges, those of everything it is built from. `name` may be an id, a name or
/// an alias, as for [`get`](crate::get). `None` if it names nothing, so an
/// unknown name is never mistaken for an entry in [`UNCONDITIONAL`], whose set
/// is empty.
pub fn rests_on(name: &str) -> Option<Assumptions> {
    crate::get(name).map(|e| Assumptions(collect(e.id, MAX_DEPTH)))
}

/// Every registry entry that rests on `a`.
pub fn affected_by(a: Assumption) -> impl Iterator<Item = &'static Entry> {
    REGISTRY
        .iter()
        .filter(move |e| Assumptions(collect(e.id, MAX_DEPTH)).contains(a))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(a: Assumption) -> std::vec::Vec<&'static str> {
        affected_by(a).map(|e| e.id).collect()
    }

    /// The lattice result of 2026-11-30 is recorded on both lattice
    /// assumptions, as not reaching the implemented parameter sets, and each
    /// lower parameter set carries the constraint to prefer the highest one.
    #[test]
    fn the_lattice_findings_are_recorded_and_acted_on() {
        for a in [Assumption::ModuleLwe, Assumption::ModuleSis] {
            let f = a.findings();
            assert!(f.iter().any(|f| f.date == "2026-11-30"), "{}", a.id());
            assert!(f.iter().all(|f| !f.reaches_implemented_parameters));
        }
        for id in [
            "ml-kem-512",
            "ml-kem-768",
            "x-wing",
            "ml-dsa-44",
            "ml-dsa-65",
            "mldsa44-ed25519-sha512",
            "mldsa65-ed25519-sha512",
            "mlkem768-ecdh-p256-sha3-256",
            "mlkem768-ecdh-p384-sha3-256",
        ] {
            let e = crate::get(id).unwrap();
            let c = e
                .constraints
                .iter()
                .find(|c| c.id == "prefer-the-highest-security-level")
                .unwrap_or_else(|| panic!("{id} does not point to the highest level"));
            assert_eq!(c.severity, crate::Severity::Serious, "{id}");
        }
        // The highest sets are what the constraint points to.
        for id in [
            "ml-kem-1024",
            "mlkem1024-p384",
            "mlkem1024-ecdh-p384-sha3-256",
            "mlkem1024-ecdh-p521-sha3-256",
            "ml-dsa-87",
            "mldsa87-ed448-shake256",
        ] {
            let e = crate::get(id).unwrap();
            assert!(
                e.constraints
                    .iter()
                    .all(|c| c.id != "prefer-the-highest-security-level"),
                "{id}"
            );
        }
    }

    /// The lattice findings cite the paper and its formalization at a pinned
    /// commit, not a moving branch, and CIRG's statement with an archived
    /// copy; and they attribute "no classical improvement" to Anthropic, as
    /// CIRG does, rather than stating it as fact.
    #[test]
    fn the_lattice_findings_cite_pinned_sources() {
        const PINNED: &str = "https://github.com/anthropics/formal-math/tree/\
                              487d55985d80f85f6b749248c513ec43eae38336/lattices";
        const PDF: &str = "https://github.com/anthropics/formal-math/blob/\
                           487d55985d80f85f6b749248c513ec43eae38336/lattices/papers/\
                           01-quasi-polynomial-quantum-algorithms.pdf";
        for a in [Assumption::ModuleLwe, Assumption::ModuleSis] {
            let found = a.findings().iter().filter(|f| f.date == "2026-11-30");
            assert_eq!(found.clone().count(), 1, "{}", a.id());
            for f in found {
                let s = f.sources;
                assert!(s.contains(&PINNED) && s.contains(&PDF), "{}", a.id());
                assert!(s.contains(&"https://cirg.org/statements/1/"), "{}", a.id());
                assert!(
                    s.iter()
                        .any(|u| u.starts_with("https://web.archive.org/web/2026")
                            && u.ends_with("/https://cirg.org/statements/1/")),
                    "{}",
                    a.id()
                );
                assert!(
                    !s.iter()
                        .any(|u| u.contains("/tree/main") || u.contains("/blob/main")),
                    "{}",
                    a.id()
                );
                assert!(
                    f.summary
                        .contains("Anthropic said it found no improvement in classical"),
                    "{}",
                    a.id()
                );
            }
        }
    }

    #[test]
    fn the_2026_12_02_advisories_are_recorded_on_public_key_and_lattice_assumptions() {
        for a in [
            Assumption::Rsa,
            Assumption::EcDiscreteLog,
            Assumption::FfDiscreteLog,
            Assumption::ModuleLwe,
            Assumption::ModuleSis,
        ] {
            let f = a.findings();
            let adv = f
                .iter()
                .find(|entry| entry.date == "2026-12-02")
                .unwrap_or_else(|| panic!("{} missing 2026-12-02 advisory", a.id()));
            assert!(!adv.reaches_implemented_parameters, "{}", a.id());
            assert!(
                adv.sources.iter().any(|u| u.contains("/Article/4662430/"))
                    && adv.sources.iter().any(|u| u.contains("/Article/4662453/")),
                "{} missing NSA/ONCD/CISA source URLs",
                a.id()
            );
            assert!(
                f.windows(2).all(|w| w[0].date <= w[1].date),
                "{} findings must be oldest first",
                a.id()
            );
        }
    }

    #[test]
    fn findings_are_dated_sourced_and_clean() {
        for a in Assumption::ALL {
            for f in a.findings() {
                let d = f.date.as_bytes();
                assert!(
                    d.len() == 10
                        && d[4] == b'-'
                        && d[7] == b'-'
                        && d.iter()
                            .enumerate()
                            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit()),
                    "{}: {}",
                    a.id(),
                    f.date
                );
                assert!(
                    !f.sources.is_empty() && f.sources.iter().all(|u| u.starts_with("https://"))
                );
                assert!(!f.summary.contains("  "), "{}: {:?}", a.id(), f.summary);
            }
        }
    }

    #[test]
    fn every_entry_rests_on_something_or_on_nothing_by_design() {
        for e in REGISTRY {
            let unconditional = UNCONDITIONAL.contains(&e.id);
            assert_eq!(
                rests_on(e.id).unwrap().is_empty(),
                unconditional,
                "{}: {}",
                e.id,
                if unconditional {
                    "listed as unconditional but rests on an assumption"
                } else {
                    "rests on no assumption; declare one in DIRECT or give it a BuiltOn edge"
                }
            );
        }
    }

    #[test]
    fn the_tables_name_only_registry_entries_once() {
        let known = |id: &str| REGISTRY.iter().any(|e| e.id == id);
        for (i, (id, a)) in DIRECT.iter().enumerate() {
            assert!(known(id), "{id} is not in the registry");
            assert!(!a.is_empty(), "{id} declares an empty list");
            assert!(
                !DIRECT[..i].iter().any(|(x, _)| x == id),
                "{id} is listed twice"
            );
            assert!(
                !UNCONDITIONAL.contains(id),
                "{id} is both direct and unconditional"
            );
        }
        for id in UNCONDITIONAL {
            assert!(known(id), "{id} is not in the registry");
        }
    }

    #[test]
    fn no_chain_reaches_the_depth_limit() {
        // collect() stops at MAX_DEPTH; if a chain were that long, or a
        // cycle existed, the answer could be silently short
        fn depth(id: &str, seen: &mut std::vec::Vec<&'static str>) -> usize {
            let Some(e) = REGISTRY.iter().find(|e| e.id == id) else {
                return 0;
            };
            assert!(!seen.contains(&e.id), "cycle through {}", e.id);
            seen.push(e.id);
            let d = e
                .edges
                .iter()
                .filter(|x| matches!(x.relation, Relation::BuiltOn | Relation::Specializes))
                .map(|x| 1 + depth(x.target, seen))
                .max()
                .unwrap_or(0);
            seen.pop();
            d
        }
        for e in REGISTRY {
            assert!(
                depth(e.id, &mut std::vec::Vec::new()) < MAX_DEPTH,
                "{}",
                e.id
            );
        }
    }

    /// The assumptions added for the post-quantum schemes this build does not
    /// contain: each is reachable by its id, and reaches exactly its one
    /// scheme, none of which has code here. Plain LWE is the exception, since
    /// FrodoKEM-1344 is implemented: it reaches the planned entry for the
    /// smaller sets and the two FrodoKEM-1344 variants, and nothing else.
    #[test]
    fn the_unbuilt_schemes_assumptions_reach_only_them() {
        assert_eq!(Assumption::from_id("lwe"), Some(Assumption::Lwe));
        assert_eq!(
            ids(Assumption::Lwe),
            ["frodokem", "frodokem-1344-shake", "frodokem-1344-aes"]
        );
        for e in affected_by(Assumption::Lwe) {
            assert_eq!(e.family, "FrodoKEM", "{}", e.id);
        }
        for (id, a, entry) in [
            ("ntru", Assumption::Ntru, "fn-dsa"),
            (
                "qc-syndrome-decoding",
                Assumption::QcSyndromeDecoding,
                "hqc",
            ),
            (
                "goppa-decoding",
                Assumption::GoppaDecoding,
                "classic-mceliece",
            ),
        ] {
            assert_eq!(Assumption::from_id(id), Some(a), "{id}");
            assert_eq!(a.id(), id);
            assert_eq!(ids(a), [entry], "{id}");
            let mut set = Assumptions::EMPTY.with(a);
            assert_eq!(set.iter().collect::<std::vec::Vec<_>>(), [a], "{id}");
            set = Assumptions::from_bits(set.bits());
            assert!(set.contains(a), "{id}");
        }
    }

    /// A result cannot reach a parameter set this library implements through
    /// an assumption nothing implemented here rests on. Checked for every
    /// assumption, so a finding added later is held to it too.
    #[test]
    fn findings_on_unimplemented_assumptions_reach_nothing_implemented() {
        use crate::ImplStatus;
        for a in Assumption::ALL {
            let implemented = affected_by(*a)
                .any(|e| matches!(e.status, ImplStatus::Available | ImplStatus::Experimental));
            if implemented {
                continue;
            }
            for f in a.findings() {
                assert!(
                    !f.reaches_implemented_parameters,
                    "{} {}: nothing implemented rests on it",
                    a.id(),
                    f.date
                );
            }
        }
    }

    /// Paper 1's NTRU result is recorded on `ntru` from the same pinned
    /// sources as the module-lattice findings, quoting the abstract's two
    /// sentences exactly, and saying that nothing implemented rests on NTRU.
    #[test]
    fn the_ntru_finding_quotes_the_abstract_and_reaches_nothing() {
        let f = Assumption::Ntru.findings();
        assert_eq!(f.len(), 1);
        let f = f[0];
        assert_eq!(f.date, "2026-11-30");
        assert!(!f.reaches_implemented_parameters);
        assert_eq!(f.sources, LATTICE_2026_11_30_SOURCES);
        for quote in [
            "\"and for NTRU lattices modulo q with a key of norm below √q we find the densest \
             rank-one submodule, which contains the key.\"",
            "\"The algorithms are galactic: the bounds on their running times are asymptotic,\"",
        ] {
            assert!(f.summary.contains(quote), "{quote}");
        }
        assert!(f
            .summary
            .contains("no algorithm implemented in this library rests on NTRU lattices"));
        assert!(affected_by(Assumption::Ntru).all(|e| e.status == crate::ImplStatus::Planned));
    }

    #[test]
    fn identifiers_round_trip_and_fit_the_set() {
        assert!(Assumption::ALL.len() <= 32);
        for (i, a) in Assumption::ALL.iter().enumerate() {
            assert_eq!(*a as usize, i, "ALL is out of declaration order");
            assert_eq!(Assumption::from_id(a.id()), Some(*a));
        }
        assert_eq!(Assumption::from_id("eth"), None);
    }

    #[test]
    fn composites_inherit_through_their_edges() {
        let set = |id| rests_on(id).unwrap().iter().collect::<std::vec::Vec<_>>();
        use Assumption::*;
        // PBKDF2-HMAC-SHA-256 and AES-CBC
        assert_eq!(set("pkcs8-pbes2"), [Aes, Sha2]);
        // X25519, HKDF-SHA-256, and AES-GCM or ChaCha20-Poly1305
        assert_eq!(
            set("hpke-x25519-sha256"),
            [EcDiscreteLog, Aes, ChaCha, Sha2]
        );
        assert_eq!(set("ml-dsa-65"), [ModuleLwe, ModuleSis, Keccak]);
        assert_eq!(set("ml-kem-768"), [ModuleLwe, Keccak]);
        // hash-based: nothing but its hashes
        assert_eq!(set("slh-dsa"), [Sha2, Keccak]);
        assert_eq!(set("hss-lms"), [Sha2, Keccak]);
        assert_eq!(set("xmss"), [Sha2, Keccak]);
        assert_eq!(set("cshake128"), [Keccak]);
        assert_eq!(set("passphrase-seal"), [ChaCha, Blake2]);
        // the key stretching function OPAQUE requires, either one
        assert_eq!(
            set("opaque-3dh-p256"),
            [EcDiscreteLog, Salsa20, Sha2, Blake2]
        );
        assert_eq!(rests_on("poly1305"), Some(Assumptions::default()));
    }

    #[test]
    fn names_resolve_as_get_does_and_unknown_ones_say_so() {
        // an alias reaches the entry, not the empty set that would read as
        // "unconditional"
        assert_eq!(rests_on("sha256"), rests_on("sha2-256"));
        assert!(rests_on("sha256").unwrap().contains(Assumption::Sha2));
        assert_eq!(rests_on("no-such-algorithm"), None);
    }

    #[test]
    fn a_lattice_break_reaches_exactly_the_lattice_schemes() {
        let mut hit = ids(Assumption::ModuleLwe);
        hit.sort_unstable();
        assert_eq!(
            hit,
            [
                // ic-ratchet keys every message from ML-KEM-1024 and a curve
                // (P-384 or X25519) together; a lattice break leaves the
                // curve half standing.
                "ic-ratchet-cnsa2",
                "ic-ratchet-pqxdh-triple",
                "ml-dsa-44",
                "ml-dsa-65",
                "ml-dsa-87",
                "ml-kem-1024",
                "ml-kem-512",
                "ml-kem-768",
                // The composites rest on ML-DSA and on a curve, and are
                // listed under each: a lattice break leaves the curve half
                // standing, but it does touch them.
                "mldsa44-ed25519-sha512",
                "mldsa65-ed25519-sha512",
                "mldsa87-ecdsa-p384-sha512",
                "mldsa87-ed448-shake256",
                // MLKEM1024-P384 rests on ML-KEM-1024 and P-384, and X-Wing on
                // ML-KEM-768 and X25519, in the same way: a lattice break
                // leaves the curve half standing. So do the composite KEMs.
                "mlkem1024-ecdh-p384-sha3-256",
                "mlkem1024-ecdh-p521-sha3-256",
                "mlkem1024-p384",
                "mlkem768-ecdh-p256-sha3-256",
                "mlkem768-ecdh-p384-sha3-256",
                "x-wing",
            ]
        );
        // nothing hash-based or symmetric is on that list, which is the
        // point of deploying SLH-DSA or LMS beside ML-DSA
        assert!(!ids(Assumption::ModuleSis).contains(&"slh-dsa"));
    }

    #[test]
    fn a_curve_break_reaches_the_protocols_built_on_curves() {
        let hit = ids(Assumption::EcDiscreteLog);
        for id in [
            "x25519",
            "ed25519",
            "hpke-p384-sha384",
            "opaque-3dh-p256",
            "ecdsa-p521-sha512",
        ] {
            assert!(hit.contains(&id), "{id}");
        }
        for id in ["ml-kem-768", "aes-256-gcm", "slh-dsa"] {
            assert!(!hit.contains(&id), "{id}");
        }
    }
}
