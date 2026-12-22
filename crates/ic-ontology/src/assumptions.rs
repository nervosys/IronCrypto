//! The hardness assumptions each algorithm rests on.
//!
//! [`Strength`] says how much work the best *known* attack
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
//!
//! # Hybrids
//!
//! A hybrid names its components with [`Combines`](crate::Relation::Combines)
//! edges, and what every component relies on, such as its combiner's hash,
//! with `BuiltOn`. [`rests_on`] and [`affected_by`] answer "which results
//! touch this?", so a hybrid rests on the union of its components'
//! assumptions: X-Wing is affected by a lattice result and by a curve result.
//! Whether it still holds is a different question, with its own functions:
//!
//! - [`survives`]: a hybrid is broken only if every component is, or if
//!   something all of them rely on is. A component is broken if any of its
//!   own assumptions is.
//! - [`stands`]: whether it may still be used or offered. A hybrid stands only
//!   if it survives with at least two components left, so that it is still a
//!   hybrid rather than one component alone under another name, and, if it was
//!   quantum-safe, with a quantum-safe component among them. For every
//!   two-component hybrid this is exactly "rests on nothing excluded", the
//!   rule before hybrids were modelled, so their answers did not change.
//! - [`strength_under`]: a standing hybrid's strength is the larger of its
//!   surviving components', field by field, and never more than its own
//!   entry declares.
//!
//! These are what [`Query::excluding`](crate::Query::excluding),
//! `select::recommend` and `ic_fips::disable_assumption` apply.
//!
//! # One-way functions
//!
//! [`Assumption::OneWayFunctions`] is the assumption under all the others:
//! each of them implies it ([`Assumption::implies`]), so excluding it asks
//! "what is left if one-way functions do not exist?", as they would not if
//! P = NP. The answer is what rests on nothing: [`UNCONDITIONAL`], whose
//! entries are secure against an unbounded adversary as long as their keys
//! are uniformly random, which no DRBG's output is without a hardness
//! assumption of its own. Every hybrid falls, since all of its components do.

use crate::{Entry, Relation, Strength, REGISTRY};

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
    /// FrodoKEM: the twelve implemented sets (`frodokem-640-shake` to
    /// `efrodokem-1344-aes`), which are never recommended, and the hybrid
    /// built on FrodoKEM-1344-SHAKE.
    Lwe,
    /// Syndrome decoding of quasi-cyclic codes in the Hamming metric. For the
    /// planned `hqc` entry; nothing implemented rests on it.
    QcSyndromeDecoding,
    /// Decoding binary Goppa codes, and telling their generator matrices from
    /// random. For the refused `classic-mceliece` entry.
    GoppaDecoding,
    /// One-way functions exist: functions easy to compute and hard to invert
    /// on average. Every other assumption here implies it
    /// ([`Assumption::implies`]), so excluding it excludes all of them and
    /// leaves only what is secure against an unbounded adversary, the
    /// entries in [`UNCONDITIONAL`]. If P = NP, no one-way function exists;
    /// the converse is not known.
    OneWayFunctions,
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
        Assumption::OneWayFunctions,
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
            Assumption::OneWayFunctions => "one-way-functions",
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
            Assumption::OneWayFunctions => {
                "One-way functions exist: some function is easy to compute and hard to invert on average."
            }
        }
    }

    /// Published results that bear on the assumption, oldest first: what
    /// each shows, and whether it reaches a parameter set this library
    /// implements. Empty where nothing is recorded, which is not a claim
    /// that nothing has been published.
    pub const fn findings(self) -> &'static [Finding] {
        match self {
            Assumption::EcDiscreteLog => &[
                TENSOR_CONTRACTION_2026_12_02,
                CLASSICAL_PK_2026_12_02,
                NIST_CLASSICAL_2026_12_03,
                ECDLP_L_HALF_2026_12_18,
            ],
            // The tensor-contraction result reaches factoring and prime-field
            // discrete logarithms through the follow-up work its section 1.6
            // records, not through its own theorems; the L[1/2] line is about
            // elliptic curves and is not recorded here.
            Assumption::Rsa | Assumption::FfDiscreteLog => &[
                TENSOR_CONTRACTION_2026_12_02,
                CLASSICAL_PK_2026_12_02,
                NIST_CLASSICAL_2026_12_03,
            ],
            Assumption::ModuleLwe => &[
                MODULE_LWE_2026_11_30,
                TENSOR_CONTRACTION_2026_12_02,
                LATTICE_GOV_STATEMENT_2026_12_02,
                NIST_LATTICE_2026_12_03,
            ],
            Assumption::ModuleSis => &[
                MODULE_SIS_2026_11_30,
                LATTICE_GOV_STATEMENT_2026_12_02,
                NIST_LATTICE_2026_12_03,
            ],
            Assumption::Ntru => &[NTRU_2026_11_30],
            _ => &[],
        }
    }

    /// The assumptions that holding `self` implies, not counting itself: if
    /// any of them is false, so is `self`.
    ///
    /// Every hardness assumption in this table implies
    /// [`OneWayFunctions`](Assumption::OneWayFunctions): a hard factoring,
    /// discrete-log or lattice problem, a pseudorandom permutation or
    /// function, and a collision- or preimage-resistant hash each give a
    /// one-way function, so if none exists, none of them holds. That is an
    /// asymptotic statement about families of functions; for a fixed
    /// parameter set it says the inverting algorithm runs in polynomial time,
    /// not that it is fast. Excluding `one-way-functions` takes the
    /// conservative reading, that every computational assumption is broken.
    /// The converse does not hold: a break of AES says nothing about
    /// one-way functions in general. `OneWayFunctions` itself implies
    /// nothing here.
    ///
    /// [`rests_on`] and [`affected_by`] follow this edge, so every entry
    /// that rests on a hardness assumption also rests on
    /// `one-way-functions`, and [`survives`], [`stands`] and
    /// [`strength_under`] take an assumption as broken when one it implies
    /// is excluded. A caller that intersects [`rests_on`] with an excluded
    /// set gets the same answer without knowing about this edge.
    pub const fn implies(self) -> Assumptions {
        match self {
            Assumption::OneWayFunctions => Assumptions::EMPTY,
            _ => Assumptions::EMPTY.with(Assumption::OneWayFunctions),
        }
    }

    /// Whether `self` is broken when every assumption in `excluded` is: it is
    /// excluded itself, or something it [`implies`](Self::implies) is.
    pub const fn falls_under(self, excluded: Assumptions) -> bool {
        excluded.contains(self) || self.implies().intersects(excluded)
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

/// The source for the tensor-contraction finding, pinned: Akshima, Bacho,
/// Huang, Kiltz, Nishaburi, Nooripoor, Tittelbach and Wiedijk, "A
/// Subexponential Time Algorithm for Elliptic Curve Discrete Logarithm",
/// version 1.0, 2026-12-02, read at `subexponential-ecdl.pdf` on `main` of
/// bochum-crypto/subexponential-ecdl; SHA-256
/// `784e7f9f958974390e23dcd137c6727e2891e200ec52c002b27ebee7040d2339`
/// (1,067,206 bytes). The branch is not a pinned revision: the file it serves
/// may change, and the paper's own version history records versions 0.1
/// (2026-10-28) and 0.2 (2026-10-29) before this one. Its abstract, its
/// section 1.4 "Practical impact" and its limitations note carry the figures
/// quoted here; sections 1.5 and 1.6 and appendices B and C carry the
/// extensions to other problems.
const TENSOR_CONTRACTION_2026_12_02_SOURCES: &[&str] =
    &["https://github.com/bochum-crypto/subexponential-ecdl/blob/main/subexponential-ecdl.pdf"];

const TENSOR_CONTRACTION_2026_12_02: Finding = Finding {
    date: "2026-12-02",
    summary: "A subexponential time algorithm for elliptic curve discrete logarithm (Akshima, \
              Bacho, Huang, Kiltz, Nishaburi, Nooripoor, Tittelbach and Wiedijk, version 1.0): \
              discrete logarithms on elliptic curves over b-bit prime fields in expected time \
              2^O(b/(log b)^(1/4)), by encoding index-calculus relation finding over randomly \
              hashed factor bases as a Boolean tensor network. It covers curves of arbitrary \
              cofactor and fixed-genus hyperelliptic Jacobians, for any base point of known \
              order, so it is not restricted to a special family. The authors call the result \
              asymptotic, conditional and galactic: it assumes a tensor contraction theorem \
              OpenAI announced and that is under external review, which the paper says also \
              follows from Anthropic's independent refutation of the exponential time \
              hypothesis, and with that theorem's parameters a saving needs a network of at \
              least 2^217 edges against a field of roughly 2^edges. Their crossover estimate \
              with Pollard's rho is a group order near 2^(2.1*10^16), and they state that it \
              \"lies far beyond the group sizes of deployed curves such as NIST P-256, NIST \
              P-521, and Ed25519\" and that for P-256 and Ed25519 the analysis gives no \
              improvement on rho's roughly 2^128 group operations. The same machinery is \
              applied in its appendices to Ring-LPN and Module-LWE, and in cited follow-up work \
              to integer factoring and to discrete logarithms in prime fields, each in time \
              2^O(n/log n) or 2^O(b/log log b), so one unproven hypothesis bears at once on the \
              elliptic-curve, prime-field, factoring and module-lattice assumptions, and a \
              hybrid of two of them is not protected by their independence. No parameter set \
              this library implements is reached, and it names no classical attack that is \
              faster at those sizes.",
    reaches_implemented_parameters: false,
    sources: TENSOR_CONTRACTION_2026_12_02_SOURCES,
};

/// The sources for the L[1/2] finding, each an abstract page on a preprint
/// host, unpinned and not peer reviewed. Both pages declare the work
/// primarily AI-generated with no part checked by a human. Only the abstract
/// pages were read, not the papers.
const ECDLP_L_HALF_2026_12_18_SOURCES: &[&str] = &[
    "https://hexagonmath.org/2612.03048v1",
    "https://hexagonmath.org/2612.03842v1",
];

const ECDLP_L_HALF_2026_12_18: Finding = Finding {
    date: "2026-12-18",
    summary: "A line of preprints claiming classical L[1/2] algorithms for elliptic curve \
              discrete logarithms, independent of the tensor contraction hypothesis: Zhang \
              claimed L_q[1/2, sqrt(12)] on 2026-12-15, Kiltz L_q[1/2, 2] for arbitrary curves \
              over F_q on 2026-12-16 by a theta-function sum over a subgroup of E^4, and Wu a \
              refinement of it on 2026-12-18. These are not index calculus and are not \
              conditional on a refuted exponential time hypothesis. Each says deployed curves \
              are out of reach: Kiltz's abstract states that \"Large hidden constants currently \
              make this attack impractical for NIST P-256 and secp256k1\", Zhang's own rough \
              estimate for a 256-bit curve is about 2^151 operations against rho's 2^128, and \
              Wu, whose title offers the constants \"Without Galactic Constants\", gives \
              exponents of 2^429 for NIST P-256 and 2^329 for secp256k1 and crossovers with rho \
              at field sizes of 1,920 to 3,520 bits, naming P-256 and Curve25519 in the family \
              that crosses over at 3,072 bits. So the published figures put these attacks \
              above, not below, the generic square-root bound at the sizes in use. Their \
              provenance is weak: both of the pages recorded here are preprints that are not \
              peer reviewed and that declare themselves primarily AI-generated with no part \
              checked by a human, and Zhang's states that its bound awaits human review. What \
              the line shows is a falling constant in the L[1/2] exponent over four days, not a \
              reachable attack; this library answers post-quantum requests with hybrids and \
              recommends the highest security level an application can support.",
    reaches_implemented_parameters: false,
    sources: ECDLP_L_HALF_2026_12_18_SOURCES,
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
              CNSA 2.0, whose key establishment and signatures (ML-KEM-1024 and ML-DSA-87, in \
              Table I of NSA advisory PP-26-4956) rest on this assumption; the joint statement \
              assessed no immediate and widespread threat.",
    reaches_implemented_parameters: false,
    sources: NSA_ONCD_CISA_2026_12_02_SOURCES,
};

/// NIST, "NIST Statement on Implications of Recent Research on Cryptographic
/// Security", 2026-12-03, in NIST's post-quantum cryptography pages; it names
/// no office or author. Read on 2026-12-04; the sentences quoted below were
/// checked against the page that day.
const NIST_2026_12_03_SOURCES: &[&str] = &[
    "https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security",
];

const NIST_LATTICE_2026_12_03: Finding = Finding {
    date: "2026-12-03",
    summary: "NIST's statement on implications of recent research on cryptographic security: \
              \"NIST has assessed the recent research results reported by Anthropic and remains \
              confident in the security of our post-quantum cryptography standards.\" It names \
              neither the research nor the standards, and says nothing about hybrids or \
              parameter sets. Recorded here because the Anthropic result of 2026-11-30 \
              recorded on this assumption is on module lattices, though the statement does not \
              say that is the research it assessed, and NIST's ML-KEM and ML-DSA (FIPS 203 and \
              204) rest on module lattices. Its first action is that \"organizations should \
              aggressively accelerate their planned transition to post quantum cryptography \
              (PQC), emphasizing and prioritizing high-risk and critical applications and \
              systems.\" With no flags this library answers key establishment and signatures \
              with post-quantum hybrids at category 5 (MLKEM1024-P384 and the ML-DSA-87 + \
              ECDSA P-384 composite), never a lattice scheme alone, and \
              ic_fips::disable_assumption cuts off an assumption at run time; a hybrid stays \
              usable only while at least two of its components survive, one of them \
              quantum-safe if it was.",
    reaches_implemented_parameters: false,
    sources: NIST_2026_12_03_SOURCES,
};

const NIST_CLASSICAL_2026_12_03: Finding = Finding {
    date: "2026-12-03",
    summary: "NIST's statement on implications of recent research on cryptographic security \
              says \"it is both prudent and urgent that NIST and the cryptography community \
              re-evaluate projections about how long quantum-vulnerable encryption algorithms \
              and standards will continue to be adequate to protect our information-based \
              society\", and \"NIST is assessing the adequacy of current quantum-vulnerable \
              encryption standards and will soon release a revised and more aggressive \
              deprecation timeline that emphasizes PQC deployment.\" It names no algorithm, and \
              the timeline is not yet published, so nothing here claims to match it. Recorded on \
              rsa, ec-discrete-log and ff-discrete-log, the assumptions under the public-key \
              algorithms this library implements that are not quantum-safe. With no flags this library never answers \
              classical key establishment alone; classical choices are reached by name, or \
              under the approved-only policy flagged not quantum-safe, and \
              ic_fips::disable_assumption stops what rests on this assumption at run time, \
              without a rebuild.",
    reaches_implemented_parameters: false,
    sources: NIST_2026_12_03_SOURCES,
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
    ("frodokem-1344-shake", &[Assumption::Lwe]),
    ("frodokem-1344-aes", &[Assumption::Lwe]),
    ("frodokem-640-shake", &[Assumption::Lwe]),
    ("frodokem-640-aes", &[Assumption::Lwe]),
    ("frodokem-976-shake", &[Assumption::Lwe]),
    ("frodokem-976-aes", &[Assumption::Lwe]),
    ("efrodokem-640-shake", &[Assumption::Lwe]),
    ("efrodokem-640-aes", &[Assumption::Lwe]),
    ("efrodokem-976-shake", &[Assumption::Lwe]),
    ("efrodokem-976-aes", &[Assumption::Lwe]),
    ("efrodokem-1344-shake", &[Assumption::Lwe]),
    ("efrodokem-1344-aes", &[Assumption::Lwe]),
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
    ("modp-2048", &[Assumption::FfDiscreteLog]),
    ("modp-3072", &[Assumption::FfDiscreteLog]),
    ("modp-4096", &[Assumption::FfDiscreteLog]),
    ("modp-6144", &[Assumption::FfDiscreteLog]),
    ("modp-8192", &[Assumption::FfDiscreteLog]),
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
/// key, Shamir's scheme over GF(2^8), the Toeplitz extractor, the one-time pad
/// and the Wegman-Carter MAC. Under their stated conditions each is
/// secure against an unbounded adversary, so no result about hardness can
/// touch it, and each still stands with `one-way-functions` excluded.
///
/// Each holds only if its keys or coefficients are uniformly random. Drawn
/// from a DRBG, they are only computationally random, and the security that
/// is left rests on the DRBG's assumptions after all; each entry carries a
/// constraint saying so. The randomness source is the caller's, so it is a
/// constraint, not an edge.
pub static UNCONDITIONAL: &[&str] = &[
    "poly1305",
    "shamir-gf256",
    "one-time-pad",
    "toeplitz-extractor",
    "wegman-carter-mac",
];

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
    let mut bits = direct(id)
        .iter()
        .fold(0, |m, a| m | a.bit() | a.implies().bits());
    if depth == 0 {
        return bits;
    }
    if let Some(e) = REGISTRY.iter().find(|e| e.id == id) {
        for edge in e.edges {
            if matches!(
                edge.relation,
                Relation::BuiltOn | Relation::Specializes | Relation::Combines
            ) {
                bits |= collect(edge.target, depth - 1);
            }
        }
    }
    bits
}

/// Every assumption the algorithm `name` rests on: its own and, through its
/// [`BuiltOn`](Relation::BuiltOn), [`Specializes`](Relation::Specializes) and
/// [`Combines`](Relation::Combines) edges, those of everything it is built
/// from. A hybrid rests on every component's assumptions: this answers which
/// results touch it, not whether it still holds, which is [`survives`]. `name` may be an id, a name or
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

/// Where [`survives`], [`stands`] and [`strength_under`] look entries and
/// their declared assumptions up: the registry ([`LIVE`]), or in the tests a
/// synthetic table that reaches branches no registry hybrid does.
#[derive(Clone, Copy)]
struct Table {
    entries: &'static [Entry],
    direct: &'static [(&'static str, &'static [Assumption])],
}

/// The registry and [`DIRECT`].
const LIVE: Table = Table {
    entries: REGISTRY,
    direct: DIRECT,
};

impl Table {
    fn entry(self, id: &str) -> Option<&'static Entry> {
        self.entries.iter().find(|e| e.id == id)
    }

    fn direct(self, id: &str) -> &'static [Assumption] {
        self.direct
            .iter()
            .find(|(e, _)| *e == id)
            .map(|(_, a)| *a)
            .unwrap_or(&[])
    }
}

/// The components of the hybrid `name`, the targets of its
/// [`Combines`](Relation::Combines) edges, in the registry's order. Empty for
/// anything that is not a hybrid, or that names nothing.
pub fn components(name: &str) -> impl Iterator<Item = &'static str> {
    crate::get(name)
        .into_iter()
        .flat_map(|e| e.edges.iter())
        .filter(|edge| edge.relation == Relation::Combines)
        .map(|edge| edge.target)
}

/// Whether the entry `id` is broken when every assumption in `excluded` is
/// taken to be broken.
///
/// An entry built on a hybrid, such as the ic-ratchet suites, which are
/// `built-on` both ML-KEM-1024 and a curve rather than combining them, is
/// broken when anything it is built on is: `built-on` means every part is
/// needed. Only `combines` edges are alternatives, which is why the ratchets,
/// whose messages are authenticated by a classical signature alone, are
/// modelled with `built-on`: a curve break is a break of the suite.
fn broken(t: Table, id: &str, excluded: Assumptions, depth: usize) -> bool {
    if t.direct(id).iter().any(|a| a.falls_under(excluded)) {
        return true;
    }
    if depth == 0 {
        return false;
    }
    let Some(e) = t.entry(id) else {
        return false;
    };
    let (mut parts, mut broken_parts) = (0, 0);
    for edge in e.edges {
        match edge.relation {
            Relation::BuiltOn | Relation::Specializes => {
                if broken(t, edge.target, excluded, depth - 1) {
                    return true;
                }
            }
            Relation::Combines => {
                parts += 1;
                if broken(t, edge.target, excluded, depth - 1) {
                    broken_parts += 1;
                }
            }
            _ => {}
        }
    }
    parts > 0 && broken_parts == parts
}

/// Whether the entry `id` may still be used with `excluded` broken; see
/// [`stands`].
fn standing(t: Table, id: &str, excluded: Assumptions, depth: usize) -> bool {
    if excluded.is_empty() {
        return true;
    }
    if t.direct(id).iter().any(|a| a.falls_under(excluded)) {
        return false;
    }
    if depth == 0 {
        return true;
    }
    let Some(e) = t.entry(id) else {
        return true;
    };
    let (mut parts, mut left, mut quantum_safe_left) = (0, 0, false);
    for edge in e.edges {
        match edge.relation {
            Relation::BuiltOn | Relation::Specializes => {
                if !standing(t, edge.target, excluded, depth - 1) {
                    return false;
                }
            }
            Relation::Combines => {
                parts += 1;
                if standing(t, edge.target, excluded, depth - 1) {
                    left += 1;
                    if let Some(c) = t.entry(edge.target) {
                        quantum_safe_left |= effective(t, c, excluded, depth - 1).quantum > 0;
                    }
                }
            }
            _ => {}
        }
    }
    parts == 0 || (left >= 2 && (e.strength.quantum == 0 || quantum_safe_left))
}

/// `e`'s strength with `excluded` broken; see [`strength_under`].
///
/// Meaningful only for an entry that stands: for one that does not, it is
/// what its standing components would give, which no caller should rely on.
fn effective(t: Table, e: &Entry, excluded: Assumptions, depth: usize) -> Strength {
    if excluded.is_empty() || depth == 0 {
        return e.strength;
    }
    let mut best = Strength {
        classical: 0,
        quantum: 0,
    };
    let mut all_left = true;
    for edge in e.edges.iter().filter(|x| x.relation == Relation::Combines) {
        match t.entry(edge.target) {
            Some(c) if standing(t, c.id, excluded, depth - 1) => {
                let s = effective(t, c, excluded, depth - 1);
                best.classical = best.classical.max(s.classical);
                best.quantum = best.quantum.max(s.quantum);
            }
            _ => all_left = false,
        }
    }
    if all_left {
        return e.strength;
    }
    Strength {
        classical: e.strength.classical.min(best.classical),
        quantum: e.strength.quantum.min(best.quantum),
    }
}

/// Whether the algorithm `name` still holds when every assumption in
/// `excluded` is taken to be broken: `false` if it rests directly, or through
/// something it is built on, on an excluded assumption, except that a hybrid
/// is broken only when every one of its components is (or when something all
/// of them rely on, such as the combiner's hash, is). `None` if `name` names
/// nothing.
///
/// This is the survival question; [`rests_on`] is the exposure question. The
/// two agree for everything that is not a hybrid. A hybrid that survives may
/// still not be usable: see [`stands`].
pub fn survives(name: &str, excluded: Assumptions) -> Option<bool> {
    crate::get(name).map(|e| !broken(LIVE, e.id, excluded, MAX_DEPTH))
}

/// Whether the algorithm `name` may still be used, or offered, when every
/// assumption in `excluded` is taken to be broken. `None` if `name` names
/// nothing.
///
/// For anything that is not a hybrid this is [`survives`]. A hybrid must also
/// keep at least two standing components, so that what is left is still a
/// hybrid: MLKEM1024-P384 with Module-LWE excluded is ECDH on P-384 alone, and
/// with elliptic curves excluded it is ML-KEM-1024 alone, and neither is
/// offered or allowed under the hybrid's name. A hybrid that was quantum-safe
/// must also keep a quantum-safe component, so it never quietly falls back to
/// classical security. ML-KEM-1024 + FrodoKEM-1344 + ECDH P-384 stands with
/// Module-LWE excluded, on FrodoKEM and P-384, and does not with plain LWE
/// excluded too.
pub fn stands(name: &str, excluded: Assumptions) -> Option<bool> {
    crate::get(name).map(|e| standing(LIVE, e.id, excluded, MAX_DEPTH))
}

/// The strength of the algorithm `name` when every assumption in `excluded`
/// is taken to be broken: its entry's own for anything that is not a hybrid,
/// or for a hybrid with every component standing. A hybrid that has lost a
/// component has the larger of its standing components' strengths, field by
/// field, since an attacker must still break each of them; and never more
/// than its entry declares, so a combiner the entry rates lower still caps it.
/// A component that is excluded counts for nothing, not for a weakened
/// figure: the policy said to take it as broken. `None` if `name` names
/// nothing.
///
/// Meaningful only for an entry that [`stands`] under the same `excluded`:
/// for one that does not, the figure is what its remaining components would
/// give, and the entry must not be used at all. [`crate::select::recommend`]
/// reports it ([`crate::select::Recommendation::strength`]) only for an
/// answer, which always stands.
pub fn strength_under(name: &str, excluded: Assumptions) -> Option<Strength> {
    crate::get(name).map(|e| effective(LIVE, e, excluded, MAX_DEPTH))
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
            // NIST's statement of 2026-12-03, on the research Anthropic
            // reported and NIST's post-quantum standards.
            let nist = f
                .iter()
                .find(|f| f.date == "2026-12-03")
                .unwrap_or_else(|| panic!("{} missing NIST's 2026-12-03 statement", a.id()));
            assert!(nist.sources.contains(&NIST_2026_12_03_URL), "{}", a.id());
            assert!(
                nist.summary.contains(
                    "\"NIST has assessed the recent research results reported by Anthropic \
                     and remains confident in the security of our post-quantum cryptography \
                     standards.\""
                ),
                "{}",
                a.id()
            );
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

    /// The December 2026 subexponential elliptic-curve results are recorded
    /// on the assumption they bear on, and recorded as reaching nothing this
    /// library implements, which is what each of them says of the deployed
    /// curves it names. A finding here that claimed otherwise would be an
    /// event calling for a response, not a documentation change, so the claim
    /// is pinned rather than left to be read off a flag nobody checks: every
    /// finding on the three classical public-key assumptions reaches no
    /// implemented parameter set, and the two summaries keep the figures the
    /// papers give for the curves in use.
    #[test]
    fn the_subexponential_curve_findings_reach_no_implemented_parameters() {
        for a in [
            Assumption::Rsa,
            Assumption::EcDiscreteLog,
            Assumption::FfDiscreteLog,
        ] {
            assert!(
                a.findings()
                    .iter()
                    .all(|f| !f.reaches_implemented_parameters),
                "{}",
                a.id()
            );
        }
        let f = Assumption::EcDiscreteLog.findings();
        let tensor = f
            .iter()
            .find(|f| f.sources == TENSOR_CONTRACTION_2026_12_02_SOURCES)
            .expect("the tensor-contraction result is recorded on ec-discrete-log");
        assert!(
            tensor.summary.contains(
                "\"lies far beyond the group sizes of deployed curves such as NIST P-256, NIST \
                 P-521, and Ed25519\""
            ),
            "the crossover the paper states is quoted"
        );
        // One hypothesis, four assumptions: the point of recording it on each
        // is that a hybrid of two of them does not escape it.
        for a in [
            Assumption::Rsa,
            Assumption::FfDiscreteLog,
            Assumption::ModuleLwe,
        ] {
            assert!(
                a.findings()
                    .iter()
                    .any(|f| f.sources == TENSOR_CONTRACTION_2026_12_02_SOURCES),
                "{}",
                a.id()
            );
        }
        let l_half = f
            .iter()
            .find(|f| f.sources == ECDLP_L_HALF_2026_12_18_SOURCES)
            .expect("the L[1/2] line is recorded on ec-discrete-log");
        for quote in [
            "\"Large hidden constants currently make this attack impractical for NIST P-256 and \
             secp256k1\"",
            "2^429 for NIST P-256",
            "primarily AI-generated with no part checked by a human",
        ] {
            assert!(l_half.summary.contains(quote), "{quote}");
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
            // Found by its own sources, not by its date: other findings are
            // dated 2026-12-02 too.
            let adv = f
                .iter()
                .find(|entry| {
                    entry
                        .sources
                        .iter()
                        .any(|u| u.contains("/Article/4662430/"))
                })
                .unwrap_or_else(|| panic!("{} missing 2026-12-02 advisory", a.id()));
            assert_eq!(adv.date, "2026-12-02", "{}", a.id());
            assert!(!adv.reaches_implemented_parameters, "{}", a.id());
            assert!(
                adv.sources.iter().any(|u| u.contains("/Article/4662453/")),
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

    const NIST_2026_12_03_URL: &str =
        "https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security";

    /// NIST's statement of 2026-12-03 is recorded where its text bears: its
    /// confidence in its post-quantum standards on the two module-lattice
    /// assumptions (checked in the lattice test above), and its coming
    /// deprecation timeline for quantum-vulnerable algorithms on the three
    /// classical public-key assumptions. Neither says an implemented
    /// parameter set is affected, and nothing else carries it.
    #[test]
    fn the_nist_statement_of_2026_12_03_is_recorded_where_it_bears() {
        let covered = [
            Assumption::Rsa,
            Assumption::EcDiscreteLog,
            Assumption::FfDiscreteLog,
            Assumption::ModuleLwe,
            Assumption::ModuleSis,
        ];
        for a in Assumption::ALL {
            let nist: std::vec::Vec<_> = a
                .findings()
                .iter()
                .filter(|f| f.sources.contains(&NIST_2026_12_03_URL))
                .collect();
            if !covered.contains(a) {
                assert!(nist.is_empty(), "{} carries NIST's statement", a.id());
                continue;
            }
            assert_eq!(nist.len(), 1, "{}", a.id());
            assert_eq!(nist[0].date, "2026-12-03", "{}", a.id());
            assert!(!nist[0].reaches_implemented_parameters, "{}", a.id());
            assert!(
                a.findings().windows(2).all(|w| w[0].date <= w[1].date),
                "{} findings must be oldest first",
                a.id()
            );
        }
        for a in &covered[..3] {
            let f = a
                .findings()
                .iter()
                .find(|f| f.date == "2026-12-03")
                .unwrap();
            assert!(
                f.summary.contains(
                    "\"NIST is assessing the adequacy of current quantum-vulnerable \
                     encryption standards and will soon release a revised and more \
                     aggressive deprecation timeline that emphasizes PQC deployment.\""
                ),
                "{}",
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
                .filter(|x| {
                    matches!(
                        x.relation,
                        Relation::BuiltOn | Relation::Specializes | Relation::Combines
                    )
                })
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
    /// FrodoKEM is implemented: it reaches the twelve FrodoKEM and eFrodoKEM
    /// sets and the three-way hybrid built on FrodoKEM-1344-SHAKE, and
    /// nothing else.
    #[test]
    fn the_unbuilt_schemes_assumptions_reach_only_them() {
        assert_eq!(Assumption::from_id("lwe"), Some(Assumption::Lwe));
        assert_eq!(
            ids(Assumption::Lwe),
            [
                "frodokem-1344-shake",
                "frodokem-1344-aes",
                "frodokem-640-shake",
                "frodokem-640-aes",
                "frodokem-976-shake",
                "frodokem-976-aes",
                "efrodokem-640-shake",
                "efrodokem-640-aes",
                "efrodokem-976-shake",
                "efrodokem-976-aes",
                "efrodokem-1344-shake",
                "efrodokem-1344-aes",
                "mlkem1024-frodokem1344-ecdh-p384"
            ]
        );
        for e in affected_by(Assumption::Lwe) {
            assert!(
                e.family == "FrodoKEM" || e.id == "mlkem1024-frodokem1344-ecdh-p384",
                "{}",
                e.id
            );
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

    /// Every hardness assumption implies one-way functions, and nothing
    /// else implies anything: the edge is one level deep, from each of the
    /// others to `one-way-functions`.
    #[test]
    fn every_hardness_assumption_implies_one_way_functions() {
        let owf = Assumptions::EMPTY.with(Assumption::OneWayFunctions);
        assert_eq!(
            Assumption::from_id("one-way-functions"),
            Some(Assumption::OneWayFunctions)
        );
        assert!(Assumption::OneWayFunctions.implies().is_empty());
        for a in Assumption::ALL {
            assert!(a.falls_under(Assumptions::EMPTY.with(*a)), "{}", a.id());
            assert!(a.falls_under(owf), "{}", a.id());
            assert!(!a.falls_under(Assumptions::EMPTY), "{}", a.id());
            if *a != Assumption::OneWayFunctions {
                assert_eq!(a.implies(), owf, "{}", a.id());
                // The converse does not hold: a break of one hardness
                // assumption is not a proof that one-way functions do not
                // exist.
                let alone = Assumptions::EMPTY.with(*a);
                assert!(
                    !Assumption::OneWayFunctions.falls_under(alone),
                    "{}",
                    a.id()
                );
            }
        }
    }

    /// The question the assumption exists to answer: with one-way functions
    /// excluded, exactly the unconditional entries survive and stand, at
    /// their own strength, and everything else rests on the excluded
    /// assumption and falls, every hybrid included, since all of its
    /// components do. Shamir's scheme is among those that stand.
    #[test]
    fn without_one_way_functions_only_the_unconditional_stand() {
        let owf = Assumptions::EMPTY.with(Assumption::OneWayFunctions);
        let mut hybrids = 0;
        for e in REGISTRY {
            let unconditional = UNCONDITIONAL.contains(&e.id);
            assert_eq!(stands(e.id, owf), Some(unconditional), "{}", e.id);
            assert_eq!(survives(e.id, owf), Some(unconditional), "{}", e.id);
            assert_eq!(
                rests_on(e.id)
                    .unwrap()
                    .contains(Assumption::OneWayFunctions),
                !unconditional,
                "{}",
                e.id
            );
            if unconditional {
                assert_eq!(strength_under(e.id, owf), Some(e.strength), "{}", e.id);
            }
            if is_hybrid(e) {
                hybrids += 1;
                assert!(!unconditional, "{}", e.id);
                for c in components(e.id) {
                    assert_eq!(stands(c, owf), Some(false), "{} part {c}", e.id);
                }
            }
        }
        assert!(hybrids >= 10, "{hybrids}");
        let mut left: std::vec::Vec<_> = REGISTRY
            .iter()
            .filter(|e| stands(e.id, owf) == Some(true))
            .map(|e| e.id)
            .collect();
        left.sort_unstable();
        assert_eq!(
            left,
            [
                "one-time-pad",
                "poly1305",
                "shamir-gf256",
                "toeplitz-extractor",
                "wegman-carter-mac"
            ]
        );
        assert_eq!(
            affected_by(Assumption::OneWayFunctions).count(),
            REGISTRY.len() - UNCONDITIONAL.len()
        );
        // Excluding it beside another assumption changes nothing more.
        let both = owf.with(Assumption::ModuleLwe);
        assert_eq!(stands("shamir-gf256", both), Some(true));
        assert_eq!(stands("mlkem1024-p384", both), Some(false));
    }

    /// The information-theoretic entries are experimental, rest on nothing, and
    /// say what their security needs: each key used once and drawn from a
    /// physical source, not a DRBG, both critical, and keys distributed out
    /// of band, serious. Shamir's scheme and Poly1305, which are implemented
    /// and rest on nothing, carry the randomness rule too, as serious: it
    /// applies only under that threat model.
    #[test]
    fn the_information_theoretic_entries_state_their_conditions() {
        use crate::{ImplStatus, Severity};
        let severity = |id: &str, c: &str| {
            crate::get(id)
                .unwrap()
                .constraints
                .iter()
                .find(|x| x.id == c)
                .unwrap_or_else(|| panic!("{id} lacks {c}"))
                .severity
        };
        for (id, reuse, paper) in [
            ("one-time-pad", "one-time-pad-never-reused", "Shannon 1949"),
            (
                "wegman-carter-mac",
                "wegman-carter-one-time-key",
                "Wegman-Carter 1981",
            ),
        ] {
            let e = crate::get(id).unwrap();
            // Built only with `--cfg ic_experimental`, and never in an
            // approved-only build.
            let built = cfg!(ic_experimental) && !cfg!(ic_approved_only);
            assert_eq!(
                e.status,
                if built {
                    ImplStatus::Experimental
                } else {
                    ImplStatus::Excluded
                },
                "{id}"
            );
            assert_eq!(e.rust_path.is_empty(), !built, "{id}");
            assert_eq!(e.example.is_empty(), !built, "{id}");
            assert!(!e.fips.permitted_in_approved_mode(), "{id}");
            assert_eq!(rests_on(id), Some(Assumptions::EMPTY), "{id}");
            assert_eq!(severity(id, reuse), Severity::Critical);
            assert_eq!(
                severity(id, "it-key-from-physical-entropy"),
                Severity::Critical
            );
            assert_eq!(
                severity(id, "key-distribution-out-of-band"),
                Severity::Serious
            );
            assert_eq!(e.standards, [paper], "{id}");
            let s = crate::standards::standard(paper).unwrap();
            assert_eq!(s.body, crate::standards::Body::Literature, "{paper}");
            assert!(e.notes.starts_with("Experimental."), "{id}");
        }
        assert_eq!(
            severity(
                "shamir-gf256",
                "shamir-physical-entropy-without-one-way-functions"
            ),
            Severity::Serious
        );
        assert_eq!(
            severity(
                "poly1305",
                "poly1305-physical-entropy-without-one-way-functions"
            ),
            Severity::Serious
        );
        assert_eq!(rests_on("shamir-gf256"), Some(Assumptions::EMPTY));
        assert!(crate::get("shamir-gf256").unwrap().edges.is_empty());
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
        // Every hardness assumption implies one-way functions, so each set
        // below ends with them; only poly1305 rests on nothing.
        // PBKDF2-HMAC-SHA-256 and AES-CBC
        assert_eq!(set("pkcs8-pbes2"), [Aes, Sha2, OneWayFunctions]);
        // X25519, HKDF-SHA-256, and AES-GCM or ChaCha20-Poly1305
        assert_eq!(
            set("hpke-x25519-sha256"),
            [EcDiscreteLog, Aes, ChaCha, Sha2, OneWayFunctions]
        );
        assert_eq!(
            set("ml-dsa-65"),
            [ModuleLwe, ModuleSis, Keccak, OneWayFunctions]
        );
        assert_eq!(set("ml-kem-768"), [ModuleLwe, Keccak, OneWayFunctions]);
        // hash-based: nothing but its hashes
        assert_eq!(set("slh-dsa"), [Sha2, Keccak, OneWayFunctions]);
        assert_eq!(set("hss-lms"), [Sha2, Keccak, OneWayFunctions]);
        assert_eq!(set("xmss"), [Sha2, Keccak, OneWayFunctions]);
        assert_eq!(set("cshake128"), [Keccak, OneWayFunctions]);
        assert_eq!(set("passphrase-seal"), [ChaCha, Blake2, OneWayFunctions]);
        // the key stretching function OPAQUE requires, either one
        assert_eq!(
            set("opaque-3dh-p256"),
            [EcDiscreteLog, Salsa20, Sha2, Blake2, OneWayFunctions]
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
                // COSE_Sign1 supports RFC 9964 ML-DSA-44/65/87 alongside
                // ECDSA, RSA-PSS and Ed25519; a lattice break reaches it for
                // ML-DSA signatures while leaving its other algorithms intact.
                "cose-sign1",
                // ic-ratchet keys every message from ML-KEM-1024 and a curve
                // (P-384 or X25519) together; a lattice break leaves the
                // curve half standing. HPKE with the post-quantum KEMs is
                // modelled the same way, and with ML-KEM alone.
                "hpke-ml-kem-1024",
                "hpke-ml-kem-512",
                "hpke-ml-kem-768",
                "hpke-mlkem1024-p384",
                "hpke-mlkem768-p256",
                "hpke-x-wing",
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
                // MLKEM1024-P384 rests on ML-KEM-1024 and P-384, MLKEM768-P256
                // on ML-KEM-768 and P-256, and X-Wing on ML-KEM-768 and X25519,
                // in the same way: a lattice break leaves the curve half
                // standing. So do the composite KEMs.
                "mlkem1024-ecdh-p384-sha3-256",
                "mlkem1024-ecdh-p521-sha3-256",
                // The three-way hybrid leaves FrodoKEM and P-384 standing.
                "mlkem1024-frodokem1344-ecdh-p384",
                "mlkem1024-p384",
                "mlkem768-ecdh-p256-sha3-256",
                "mlkem768-ecdh-p384-sha3-256",
                "mlkem768-p256",
                // RFC 3161 time-stamp verification supports RFC 9882
                // ML-DSA-44/65/87 alongside ECDSA, RSA and Ed25519; a lattice
                // break reaches it for ML-DSA TSA keys while leaving its other
                // algorithms intact.
                "rfc3161-tst",
                "x-wing",
            ]
        );
        // nothing hash-based or symmetric is on that list, which is the
        // point of deploying SLH-DSA or LMS beside ML-DSA
        assert!(!ids(Assumption::ModuleSis).contains(&"slh-dsa"));
    }

    /// The exclusion sets the hybrid tests walk: none, each assumption alone,
    /// and the pairs that take out one or both halves of each hybrid.
    fn exclusion_sets() -> std::vec::Vec<Assumptions> {
        use Assumption::*;
        let mut sets = std::vec![Assumptions::EMPTY];
        sets.extend(Assumption::ALL.iter().map(|a| Assumptions::EMPTY.with(*a)));
        for (a, b) in [
            (ModuleLwe, EcDiscreteLog),
            (ModuleLwe, ModuleSis),
            (ModuleLwe, Lwe),
            (EcDiscreteLog, Lwe),
            (ModuleLwe, Keccak),
            (ModuleLwe, Sha2),
        ] {
            sets.push(Assumptions::EMPTY.with(a).with(b));
        }
        sets
    }

    fn is_hybrid(e: &Entry) -> bool {
        components(e.id).next().is_some()
    }

    /// The hybrids are modelled as hybrids: their components are `Combines`
    /// edges, and their combiners' hashes stay `BuiltOn`.
    /// A synthetic table for the branches no registry hybrid reaches. Every
    /// entry is a copy of `sha2-256`'s with its id, strength and edges
    /// replaced; only those, and the declared assumptions, are read.
    fn synthetic() -> Table {
        use Assumption::*;
        let base = *crate::get("sha2-256").unwrap();
        let s = |classical, quantum| Strength { classical, quantum };
        let parts = |ids: &'static [&'static str]| -> &'static [crate::Edge] {
            std::boxed::Box::leak(
                ids.iter()
                    .map(|id| crate::Edge {
                        relation: Relation::Combines,
                        target: id,
                    })
                    .collect::<std::vec::Vec<_>>()
                    .into_boxed_slice(),
            )
        };
        let entry = |id, strength, edges| Entry {
            id,
            strength,
            edges,
            ..base
        };
        let entries = std::vec![
            // Two classical parts and one lattice part, rated quantum-safe.
            entry("cc-l", s(128, 128), parts(&["curve", "rsa", "lattice"])),
            // Three parts of different strengths, rated as the strongest.
            entry(
                "strong-mid-weak",
                s(256, 256),
                parts(&["strong", "mid", "weak"])
            ),
            // The same parts, rated lower than the two that survive.
            entry("capped", s(160, 100), parts(&["strong", "mid", "weak"])),
            entry("curve", s(128, 0), &[]),
            entry("rsa", s(128, 0), &[]),
            entry("lattice", s(192, 192), &[]),
            entry("strong", s(256, 256), &[]),
            entry("mid", s(192, 128), &[]),
            entry("weak", s(128, 0), &[]),
        ];
        let direct: &'static [(&'static str, &'static [Assumption])] = &[
            ("curve", &[EcDiscreteLog]),
            ("rsa", &[Rsa]),
            ("lattice", &[ModuleLwe]),
            ("strong", &[Lwe]),
            ("mid", &[ModuleLwe]),
            ("weak", &[EcDiscreteLog]),
        ];
        Table {
            entries: std::boxed::Box::leak(entries.into_boxed_slice()),
            direct,
        }
    }

    fn stands_in(t: Table, id: &str, excluded: Assumptions) -> bool {
        standing(t, id, excluded, MAX_DEPTH)
    }

    fn strength_in(t: Table, id: &str, excluded: Assumptions) -> Strength {
        effective(t, t.entry(id).unwrap(), excluded, MAX_DEPTH)
    }

    /// Rule (b): a hybrid rated quantum-safe that keeps two components, but
    /// no quantum-safe one, does not stand. With its lattice part excluded,
    /// two classical parts remain and it is refused; with a classical part
    /// excluded instead, a classical and the lattice part remain and it
    /// stands. No registry hybrid has two classical parts, so only this
    /// table reaches the check.
    #[test]
    fn two_classical_parts_left_do_not_make_a_quantum_safe_hybrid() {
        use Assumption::*;
        let t = synthetic();
        let none = Assumptions::EMPTY;
        assert!(stands_in(t, "cc-l", none));
        assert!(!broken(t, "cc-l", none.with(ModuleLwe), MAX_DEPTH));
        assert!(!stands_in(t, "cc-l", none.with(ModuleLwe)));
        assert_eq!(strength_in(t, "cc-l", none.with(ModuleLwe)).quantum, 0);
        assert!(stands_in(t, "cc-l", none.with(EcDiscreteLog)));
        assert!(stands_in(t, "cc-l", none.with(Rsa)));
        // Two parts gone: one left, which is never a hybrid.
        assert!(!stands_in(t, "cc-l", none.with(EcDiscreteLog).with(Rsa)));
    }

    /// Rule (c): a three-part hybrid that loses a part takes the larger of
    /// what is left, field by field, and never more than it is rated. Losing
    /// the strongest part leaves 192/128; losing the weakest leaves the
    /// rating; a hybrid rated below its parts stays at its rating.
    #[test]
    fn a_hybrid_that_loses_a_part_takes_the_strength_left() {
        use Assumption::*;
        let t = synthetic();
        let s = |classical, quantum| Strength { classical, quantum };
        let none = Assumptions::EMPTY;
        assert_eq!(strength_in(t, "strong-mid-weak", none), s(256, 256));
        assert_eq!(
            strength_in(t, "strong-mid-weak", none.with(Lwe)),
            s(192, 128)
        );
        assert!(stands_in(t, "strong-mid-weak", none.with(Lwe)));
        assert_eq!(
            strength_in(t, "strong-mid-weak", none.with(EcDiscreteLog)),
            s(256, 256)
        );
        assert_eq!(
            strength_in(t, "strong-mid-weak", none.with(ModuleLwe)),
            s(256, 256)
        );
        assert_eq!(strength_in(t, "capped", none.with(Lwe)), s(160, 100));
        assert_eq!(strength_in(t, "capped", none), s(160, 100));
    }

    #[test]
    fn the_hybrids_name_their_components() {
        for (id, parts) in [
            ("x-wing", ["ml-kem-768", "x25519"]),
            ("mlkem1024-p384", ["ml-kem-1024", "ecdh-p384"]),
            ("mlkem768-p256", ["ml-kem-768", "ecdh-p256"]),
            ("mlkem768-ecdh-p256-sha3-256", ["ml-kem-768", "ecdh-p256"]),
            ("mlkem768-ecdh-p384-sha3-256", ["ml-kem-768", "ecdh-p384"]),
            ("mlkem1024-ecdh-p384-sha3-256", ["ml-kem-1024", "ecdh-p384"]),
            ("mlkem1024-ecdh-p521-sha3-256", ["ml-kem-1024", "ecdh-p521"]),
            ("mldsa44-ed25519-sha512", ["ml-dsa-44", "ed25519"]),
            ("mldsa65-ed25519-sha512", ["ml-dsa-65", "ed25519"]),
            ("mldsa87-ed448-shake256", ["ml-dsa-87", "ed448"]),
            (
                "mldsa87-ecdsa-p384-sha512",
                ["ml-dsa-87", "ecdsa-p384-sha384"],
            ),
        ] {
            assert_eq!(components(id).collect::<std::vec::Vec<_>>(), parts, "{id}");
        }
        assert!(crate::get("x-wing")
            .unwrap()
            .edges
            .iter()
            .any(|e| e.relation == Relation::BuiltOn && e.target == "sha3-256"));
        assert_eq!(components("ml-kem-1024").count(), 0);
        assert_eq!(components("no-such-algorithm").count(), 0);
    }

    /// Every hybrid has at least two components, each a registry entry, and
    /// declares no more strength than its strongest component has: otherwise
    /// `strength_under` could rate a hybrid that lost a part above the part
    /// that is left.
    #[test]
    fn every_hybrid_is_bounded_by_its_components() {
        for e in REGISTRY.iter().filter(|e| is_hybrid(e)) {
            let parts: std::vec::Vec<_> = components(e.id)
                .map(|c| crate::get(c).unwrap_or_else(|| panic!("{}: {c}", e.id)))
                .collect();
            assert!(parts.len() >= 2, "{}", e.id);
            let c = parts.iter().map(|p| p.strength.classical).max().unwrap();
            let q = parts.iter().map(|p| p.strength.quantum).max().unwrap();
            assert!(
                e.strength.classical <= c && e.strength.quantum <= q,
                "{}",
                e.id
            );
            for p in &parts {
                assert!(!is_hybrid(p), "{} combines the hybrid {}", e.id, p.id);
            }
        }
    }

    /// For everything that is not a hybrid, surviving and standing are what
    /// they were before hybrids were modelled: resting on nothing excluded.
    /// Its strength never changes.
    #[test]
    fn outside_hybrids_survival_is_the_old_rule() {
        for e in REGISTRY.iter().filter(|e| !is_hybrid(e)) {
            for ex in exclusion_sets() {
                let old = !rests_on(e.id).unwrap().intersects(ex);
                // The ratchets are built on hybrids; they are not hybrids
                // themselves, and they rest directly on both halves.
                assert_eq!(survives(e.id, ex), Some(old), "{} {ex:?}", e.id);
                assert_eq!(stands(e.id, ex), Some(old), "{} {ex:?}", e.id);
                assert_eq!(strength_under(e.id, ex), Some(e.strength), "{}", e.id);
            }
        }
        assert_eq!(survives("no-such-algorithm", Assumptions::EMPTY), None);
        assert_eq!(stands("no-such-algorithm", Assumptions::EMPTY), None);
        assert_eq!(
            strength_under("no-such-algorithm", Assumptions::EMPTY),
            None
        );
    }

    /// A two-component hybrid stands exactly when it rests on nothing
    /// excluded, so turning its components into `Combines` edges changed no
    /// answer. It survives (rule a) while either half does, which is what
    /// `survives` reports, but one half alone is not offered.
    #[test]
    fn a_two_part_hybrid_stands_only_whole() {
        use Assumption::*;
        for e in REGISTRY.iter().filter(|e| components(e.id).count() == 2) {
            for ex in exclusion_sets() {
                let old = !rests_on(e.id).unwrap().intersects(ex);
                assert_eq!(stands(e.id, ex), Some(old), "{} {ex:?}", e.id);
                if old {
                    assert_eq!(strength_under(e.id, ex), Some(e.strength), "{}", e.id);
                }
            }
        }
        let lattice = Assumptions::EMPTY.with(ModuleLwe);
        let curve = Assumptions::EMPTY.with(EcDiscreteLog);
        for id in ["x-wing", "mlkem1024-p384", "mlkem768-p256"] {
            // Either half alone survives, and is not enough to stand on.
            assert_eq!(survives(id, lattice), Some(true), "{id}");
            assert_eq!(survives(id, curve), Some(true), "{id}");
            assert_eq!(stands(id, lattice), Some(false), "{id}");
            assert_eq!(stands(id, curve), Some(false), "{id}");
            // Both halves gone, or the combiner's hash: broken.
            assert_eq!(survives(id, lattice.union(curve)), Some(false), "{id}");
            assert_eq!(survives(id, Assumptions::EMPTY.with(Keccak)), Some(false));
            // And it is still affected by both: the exposure question.
            let r = rests_on(id).unwrap();
            assert!(r.contains(ModuleLwe) && r.contains(EcDiscreteLog), "{id}");
            assert!(affected_by(ModuleLwe).any(|e| e.id == id), "{id}");
        }
        // The P-384 composite signature, likewise: its classical half alone
        // survives a lattice exclusion and does not stand.
        let sis = Assumptions::EMPTY.with(ModuleSis);
        assert_eq!(survives("mldsa87-ecdsa-p384-sha512", sis), Some(true));
        assert_eq!(stands("mldsa87-ecdsa-p384-sha512", sis), Some(false));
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
