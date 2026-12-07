//! Composite ML-DSA: ML-DSA and a traditional signature over one message,
//! both required, per RFC 10073.
//!
//! Four of the RFC's algorithms: the three whose traditional half is EdDSA,
//! and ML-DSA-87 with ECDSA on P-384, whose halves are CNSA 2.0's and CNSA
//! 1.0's signature algorithms:
//!
//! | algorithm | OID | pre-hash |
//! |---|---|---|
//! | `id-MLDSA44-Ed25519-SHA512` | 1.3.6.1.5.5.7.6.39 | SHA-512 |
//! | `id-MLDSA65-Ed25519-SHA512` | 1.3.6.1.5.5.7.6.48 | SHA-512 |
//! | `id-MLDSA87-Ed448-SHAKE256` | 1.3.6.1.5.5.7.6.51 | SHAKE256, 64 bytes |
//! | `id-MLDSA87-ECDSA-P384-SHA512` | 1.3.6.1.5.5.7.6.49 | SHA-512 |
//!
//! Both components sign the message representative
//!
//! ```text
//! M' = "CompositeAlgorithmSignatures2025" || Label || len(ctx) || ctx || PH(M)
//! ```
//!
//! ML-DSA under the algorithm's label as its own context, EdDSA with none,
//! ECDSA as `ecdsa-with-SHA384` (RFC section 6), which hashes `M'` again
//! with SHA-384. A signature verifies only if both halves do, so it stands
//! while either ML-DSA or the curve does.
//!
//! The encodings are concatenations (RFC section 4): a public key is the
//! ML-DSA key then the traditional key, a private key the 32-byte ML-DSA seed
//! then the traditional private key, a signature the ML-DSA signature then
//! the traditional one. For EdDSA every component is fixed length, so each
//! total is exact and checked exactly. For ECDSA the public key is the 97-byte
//! uncompressed point and the private key an RFC 5915 `ECPrivateKey` naming
//! the curve and without the public key, 64 bytes, so both totals are still
//! exact; the signature is a DER `Ecdsa-Sig-Value`, whose length follows the
//! top bits of `r` and `s`, so [`Composite::signature_len`] is that
//! composite's longest and [`sign`] returns the length it wrote.
//!
//! ECDSA signing here is deterministic, RFC 6979, as it is everywhere in this
//! library; the RFC asks only that each half be signed per its own
//! specification, and FIPS 186-5 allows either. ML-DSA's half is hedged.
//!
//! RFC 10073 (November 2026) was published from
//! draft-ietf-lamps-pq-composite-sigs-19 with the wire format unchanged:
//! the label, the prefix, the OIDs and the encodings are the draft's, and so
//! are the Appendix E vectors this is checked against.

// Every composite is compiled out of an approved-only build. The EdDSA ones
// need EdDSA, which that build leaves out. ML-DSA-87 with ECDSA P-384 is built
// from two approved components, but the composite construction (RFC 10073)
// is not a NIST-approved scheme, and this module claims no
// approval for it -- as it claims none for the MLKEM1024-P384 combiner. An
// approved-only build signs with ML-DSA-87 and ECDSA P-384 separately and
// requires both. The algorithm names and lengths stay, so keys and
// SignatureAlgorithm can name a composite in every build.
#[cfg(not(ic_approved_only))]
mod ops;
#[cfg(not(ic_approved_only))]
pub use ops::{
    generate, private_key_from_parts, public_key, self_test, sign, verify, verify_streamed,
};

/// A composite ML-DSA algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Composite {
    /// `id-MLDSA44-Ed25519-SHA512`.
    MlDsa44Ed25519Sha512,
    /// `id-MLDSA65-Ed25519-SHA512`.
    MlDsa65Ed25519Sha512,
    /// `id-MLDSA87-Ed448-SHAKE256`.
    MlDsa87Ed448Shake256,
    /// `id-MLDSA87-ECDSA-P384-SHA512`: ML-DSA-87 and ECDSA over P-384.
    MlDsa87EcdsaP384Sha512,
}

impl Composite {
    /// Every composite here.
    pub const ALL: [Composite; 4] = [
        Self::MlDsa44Ed25519Sha512,
        Self::MlDsa65Ed25519Sha512,
        Self::MlDsa87Ed448Shake256,
        Self::MlDsa87EcdsaP384Sha512,
    ];

    /// The ontology identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::MlDsa44Ed25519Sha512 => "mldsa44-ed25519-sha512",
            Self::MlDsa65Ed25519Sha512 => "mldsa65-ed25519-sha512",
            Self::MlDsa87Ed448Shake256 => "mldsa87-ed448-shake256",
            Self::MlDsa87EcdsaP384Sha512 => "mldsa87-ecdsa-p384-sha512",
        }
    }

    /// The signature label, bound into every signature (RFC section 6).
    pub const fn label(self) -> &'static [u8] {
        match self {
            Self::MlDsa44Ed25519Sha512 => b"COMPSIG-MLDSA44-Ed25519-SHA512",
            Self::MlDsa65Ed25519Sha512 => b"COMPSIG-MLDSA65-Ed25519-SHA512",
            Self::MlDsa87Ed448Shake256 => b"COMPSIG-MLDSA87-Ed448-SHAKE256",
            Self::MlDsa87EcdsaP384Sha512 => b"COMPSIG-MLDSA87-ECDSA-P384-SHA512",
        }
    }

    /// The object identifier's DER content bytes: 1.3.6.1.5.5.7.6.39, .48,
    /// .51 and .49.
    pub const fn oid(self) -> &'static [u8] {
        match self {
            Self::MlDsa44Ed25519Sha512 => &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x27],
            Self::MlDsa65Ed25519Sha512 => &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x30],
            Self::MlDsa87Ed448Shake256 => &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x33],
            Self::MlDsa87EcdsaP384Sha512 => &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x31],
        }
    }

    /// The composite whose object identifier this is.
    pub fn from_oid(oid: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.oid() == oid)
    }

    /// Lengths of the ML-DSA and traditional public keys, private keys and
    /// signatures, in that order; for ECDSA's DER signature, the longest.
    const fn parts(self) -> [(usize, usize); 3] {
        use ic_mldsa::{sign as m65, sign44 as m44, sign87 as m87};
        match self {
            Self::MlDsa44Ed25519Sha512 => [
                (m44::PUBLIC_KEY_LEN, 32),
                (32, 32),
                (m44::SIGNATURE_LEN, 64),
            ],
            Self::MlDsa65Ed25519Sha512 => [
                (m65::PUBLIC_KEY_LEN, 32),
                (32, 32),
                (m65::SIGNATURE_LEN, 64),
            ],
            Self::MlDsa87Ed448Shake256 => [
                (m87::PUBLIC_KEY_LEN, 57),
                (32, 57),
                (m87::SIGNATURE_LEN, 114),
            ],
            // The uncompressed point; `ECPrivateKey` with the curve and no
            // public key, `30 3e 02 01 01 04 30 <d> a0 07 06 05 2b 81 04 00
            // 22`; `Ecdsa-Sig-Value` with both integers 49 bytes.
            Self::MlDsa87EcdsaP384Sha512 => [
                (m87::PUBLIC_KEY_LEN, 97),
                (32, 64),
                (m87::SIGNATURE_LEN, 104),
            ],
        }
    }

    /// The public key's length: 1344, 1984, 2649 or 2689 bytes.
    pub const fn public_key_len(self) -> usize {
        let (a, b) = self.parts()[0];
        a + b
    }

    /// The private key's length: 64, 64, 89 or 96 bytes.
    pub const fn private_key_len(self) -> usize {
        let (a, b) = self.parts()[1];
        a + b
    }

    /// The longest signature: 2484, 3373, 4741 or 4731 bytes.
    ///
    /// Every signature of the three EdDSA composites is exactly this long.
    /// [`Composite::MlDsa87EcdsaP384Sha512`]'s ECDSA half is DER, so its
    /// signatures are up to this long, and [`sign`] returns how long.
    pub const fn signature_len(self) -> usize {
        let (a, b) = self.parts()[2];
        a + b
    }
}

/// The 48-byte P-384 scalar of an ECDSA composite's traditional private key:
/// an RFC 5915 `ECPrivateKey` naming P-384 and carrying no public key, as
/// RFC 10073 section 4 requires.
#[cfg(not(ic_approved_only))]
fn p384_scalar(trad: &[u8]) -> ic_core::Result<&[u8]> {
    use ic_pkix::{private_key::parse_ec_private_key, KeyAlgorithm, PrivateKeyInfo};
    match parse_ec_private_key(trad, None)? {
        PrivateKeyInfo::Ec {
            algorithm: KeyAlgorithm::EcP384,
            private_key,
            public_key: None,
        } => Ok(private_key),
        _ => Err(ic_core::err!(
            MalformedEncoding,
            "composite ecdsa private key is not a p-384 ECPrivateKey without its public key"
        )),
    }
}
