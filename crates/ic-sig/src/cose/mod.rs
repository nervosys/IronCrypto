//! COSE_Sign1 (RFC 9052 section 4.2), signed and verified.
//!
//! One signer, one signature, the payload carried or detached: the structure
//! C2PA manifests are signed in. The signer's certificate chain travels in
//! the `x5chain` header (label 33, RFC 9360), and any other header a profile
//! needs, such as C2PA's `sigTst2` timestamp, is added through
//! [`Sign1Builder`].
//!
//! ```
//! # #[cfg(not(ic_approved_only))]
//! # fn main() -> ic_core::Result<()> {
//! use ic_sig::cose::{self, Algorithm};
//! use ic_sig::{PublicKey, SoftwareSigner};
//! use ic_core::sig::Signer;
//!
//! // An Ed25519 key in memory, read from PKCS#8.
//! let mut pkcs8 = [0u8; 64];
//! let n = ic_pkix::PrivateKeyInfo::Ed25519(&[7u8; 32]).to_der(&mut pkcs8)?;
//! let signer = SoftwareSigner::from_pkcs8(&pkcs8[..n])?;
//! # struct Zero;
//! # impl ic_core::traits::RandomSource for Zero {
//! #     fn fill(&mut self, out: &mut [u8]) -> ic_core::Result<()> { out.fill(0); Ok(()) }
//! # }
//! # let mut rng = Zero;
//!
//! let leaf_der: &[u8] = b"the signer's certificate, DER";
//! let signed = cose::sign1_detached(
//!     b"manifest", &signer, Algorithm::EdDsa, &[leaf_der], b"", &mut rng,
//! )?;
//!
//! let key = PublicKey::from_spki(signer.public_key())?;
//! let verified = cose::verify1(&signed, Some(b"manifest"), b"", &key)?;
//! assert_eq!(verified.alg(), Algorithm::EdDsa);
//! assert_eq!(verified.x5chain(), [leaf_der]);
//! assert!(cose::verify1(&signed, Some(b"other"), b"", &key).is_err());
//! # Ok(())
//! # }
//! # #[cfg(ic_approved_only)]
//! # fn main() {}
//! ```
//!
//! # Algorithms
//!
//! | [`Algorithm`] | COSE value | Key | Signature |
//! |---|---|---|---|
//! | `ES256` | -7 | P-256 | `r \|\| s`, 64 bytes |
//! | `ES384` (the default) | -35 | P-384 | `r \|\| s`, 96 bytes |
//! | `ES512` | -36 | P-521 | `r \|\| s`, 132 bytes |
//! | `PS256` | -37 | RSA, 2048 bits or more | RSASSA-PSS, SHA-256, 32-byte salt |
//! | `PS384` | -38 | RSA, 2048 bits or more | RSASSA-PSS, SHA-384, 48-byte salt |
//! | `PS512` | -39 | RSA, 2048 bits or more | RSASSA-PSS, SHA-512, 64-byte salt |
//! | `EdDSA` | -8 | Ed25519 | 64 bytes |
//! | `Ed25519` | -19 | Ed25519 | 64 bytes |
//! | `ML-DSA-44` | -48 | ML-DSA-44 (1,312 bytes) | 2,420 bytes |
//! | `ML-DSA-65` | -49 | ML-DSA-65 (1,952 bytes) | 3,309 bytes |
//! | `ML-DSA-87` | -50 | ML-DSA-87 (2,592 bytes) | 4,627 bytes |
//!
//! ECDSA signatures are the fixed-width `r || s` RFC 9053 section 2.1
//! specifies, not the DER that X.509 carries. RSASSA-PSS is as RFC 8230
//! specifies it: MGF1 over the same hash, salt as long as the hash. `EdDSA`
//! is RFC 9053's polymorphic identifier, which is C2PA's; this reads it as
//! Ed25519 only and refuses an Ed448 key under it. `Ed25519` is RFC 9864's
//! fully specified identifier for the same signature, which RFC 9864
//! registers in place of `EdDSA`. `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`
//! are RFC 9964's identifiers for FIPS 204 pure ML-DSA over the
//! `Sig_structure` with an empty FIPS 204 context string, carrying the raw
//! FIPS 204 signature bytes; as FIPS 204 algorithms, all three remain available
//! in `ic_approved_only` builds. The default is ES384, for CNSA.
//!
//! # What verification refuses
//!
//! - Anything that is not a COSE_Sign1, tagged 18 or untagged, in
//!   well-formed CBOR ([`cbor`] lists what that refuses, indefinite lengths
//!   among it), or that has bytes after it.
//! - A message without `alg` in its protected header, or with `alg` in its
//!   unprotected header; an `alg` not in the table above is `Unsupported`.
//! - A key that is not the key type `alg` names, as `InvalidParameter`: an
//!   attacker who picks the algorithm must not get to choose how the key is
//!   read.
//! - A duplicate header label, within a bucket or across the two.
//! - A `crit` header that is not in the protected bucket, is empty, or lists
//!   a label absent from the protected bucket; and one that lists a label not
//!   understood, as `Unsupported`. Understood are `alg`, `kid` and
//!   `x5chain`, and whatever the caller adds through
//!   [`VerifyOptions::understood_critical`].
//! - A detached payload passed for a message that carries one, and none
//!   passed for a message that does not: one message, one payload.
//!
//! A signature that does not verify, for any reason to do with the signature,
//! is `AuthenticationFailed`.
//!
//! # What verification accepts
//!
//! RFC 9052 does not require a received message to be in deterministic
//! encoding, and nothing is gained by asking: the signature covers the
//! protected header as the exact bytes the message carries, which are hashed
//! as received and never re-encoded, and the unprotected header is not
//! signed at all. So a map whose keys are out of order, or a head longer
//! than its argument needs, is read in either header, and anywhere else in
//! the message, as another implementation may write it. A caller that wants
//! RFC 8949 core deterministic encoding throughout sets
//! [`VerifyOptions::require_canonical`]. What this module writes is always
//! deterministic.
//!
//! # What verification does not do
//!
//! It does not validate the certificate chain. [`Verified::x5chain`] is the
//! DER the message carried; a caller that trusts the leaf's key must first
//! build and check the path to a trust anchor, and should resolve the key
//! from that leaf through [`verify1_with`]. Until then the chain is a claim,
//! and the signature proves only that the holder of the key it was checked
//! with signed.
//!
//! # Allocation
//!
//! This module allocates: messages and headers are built in a `Vec`, and the
//! parsed header lists are `Vec`s. The rest of the crate does not.

pub mod cbor;

use crate::PublicKey;
use alloc::vec::Vec;
use cbor::{Encoder, Item};
use ic_core::sig::{SignatureAlgorithm, Signer};
use ic_core::traits::{RandomSource, SignatureScheme};
use ic_core::{ensure, err, Result};

/// The CBOR tag of a COSE_Sign1 (RFC 9052 section 4.2).
pub const TAG: u64 = 18;
/// The `alg` header label.
pub const ALG: i64 = 1;
/// The `crit` header label.
pub const CRIT: i64 = 2;
/// The `content type` header label.
pub const CONTENT_TYPE: i64 = 3;
/// The `kid` header label.
pub const KID: i64 = 4;
/// The `x5chain` header label (RFC 9360).
pub const X5CHAIN: i64 = 33;

/// The labels this module understands, which a `crit` may list without the
/// caller's say.
const UNDERSTOOD: [i64; 3] = [ALG, KID, X5CHAIN];

/// A COSE signature algorithm, of those C2PA 2.x allows, RFC 9864's
/// fully specified Ed25519, and RFC 9964's ML-DSA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Algorithm {
    /// ECDSA over P-256 with SHA-256 (RFC 9053), -7.
    Es256,
    /// ECDSA over P-384 with SHA-384 (RFC 9053), -35. The default.
    Es384,
    /// ECDSA over P-521 with SHA-512 (RFC 9053), -36.
    Es512,
    /// RSASSA-PSS with SHA-256 (RFC 8230), -37.
    Ps256,
    /// RSASSA-PSS with SHA-384 (RFC 8230), -38.
    Ps384,
    /// RSASSA-PSS with SHA-512 (RFC 8230), -39.
    Ps512,
    /// EdDSA (RFC 9053), -8, here always over Ed25519.
    EdDsa,
    /// Ed25519 (RFC 9864), -19.
    Ed25519,
    /// ML-DSA-44 (FIPS 204, RFC 9964), -48.
    MlDsa44,
    /// ML-DSA-65 (FIPS 204, RFC 9964), -49.
    MlDsa65,
    /// ML-DSA-87 (FIPS 204, RFC 9964), -50.
    MlDsa87,
}

impl Algorithm {
    /// ES384: CNSA's curve and hash.
    pub const DEFAULT: Self = Self::Es384;

    /// Every algorithm, in the table's order.
    pub const ALL: &'static [Self] = &[
        Self::Es256,
        Self::Es384,
        Self::Es512,
        Self::Ps256,
        Self::Ps384,
        Self::Ps512,
        Self::EdDsa,
        Self::Ed25519,
        Self::MlDsa44,
        Self::MlDsa65,
        Self::MlDsa87,
    ];

    /// The value COSE's registry gives it.
    #[must_use]
    pub const fn value(self) -> i64 {
        match self {
            Self::Es256 => -7,
            Self::Es384 => -35,
            Self::Es512 => -36,
            Self::Ps256 => -37,
            Self::Ps384 => -38,
            Self::Ps512 => -39,
            Self::EdDsa => -8,
            Self::Ed25519 => -19,
            Self::MlDsa44 => -48,
            Self::MlDsa65 => -49,
            Self::MlDsa87 => -50,
        }
    }

    /// The algorithm a COSE value names, if it is one of these.
    #[must_use]
    pub fn from_value(value: i64) -> Option<Self> {
        Self::ALL.iter().copied().find(|a| a.value() == value)
    }

    /// Its name in COSE's registry.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::Es512 => "ES512",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
            Self::EdDsa => "EdDSA",
            Self::Ed25519 => "Ed25519",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// The signature algorithm it signs with.
    #[must_use]
    pub const fn signature_algorithm(self) -> SignatureAlgorithm {
        use SignatureAlgorithm as A;
        match self {
            Self::Es256 => A::EcdsaP256Sha256,
            Self::Es384 => A::EcdsaP384Sha384,
            Self::Es512 => A::EcdsaP521Sha512,
            Self::Ps256 => A::RsaPssSha256,
            Self::Ps384 => A::RsaPssSha384,
            Self::Ps512 => A::RsaPssSha512,
            Self::EdDsa | Self::Ed25519 => A::Ed25519,
            Self::MlDsa44 => A::MlDsa44,
            Self::MlDsa65 => A::MlDsa65,
            Self::MlDsa87 => A::MlDsa87,
        }
    }

    /// For ECDSA, the length of `r` or `s`; `None` otherwise.
    const fn ecdsa_scalar_len(self) -> Option<usize> {
        match self {
            Self::Es256 => Some(32),
            Self::Es384 => Some(48),
            Self::Es512 => Some(66),
            _ => None,
        }
    }
}

/// A header label: an integer or a text string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Label<'a> {
    /// An integer label, such as 33 for `x5chain`.
    Int(i64),
    /// A text label, such as C2PA's `"sigTst2"`.
    Text(&'a str),
}

impl Label<'_> {
    fn encode(&self, e: &mut Encoder) {
        match *self {
            Self::Int(i) => e.int(i),
            Self::Text(t) => e.text(t),
        };
    }
}

/// A header value to write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Value<'a> {
    /// A byte string.
    Bytes(&'a [u8]),
    /// A text string.
    Text(&'a str),
    /// An integer.
    Int(i64),
    /// Any item, already encoded. It must be one item in core deterministic
    /// encoding, which [`cbor::Encoder`] writes, or signing refuses it.
    Cbor(&'a [u8]),
}

impl Value<'_> {
    fn encode(&self, e: &mut Encoder) -> Result<()> {
        match *self {
            Self::Bytes(b) => {
                e.bytes(b);
            }
            Self::Text(t) => {
                e.text(t);
            }
            Self::Int(i) => {
                e.int(i);
            }
            Self::Cbor(c) => {
                e.raw(c)?;
            }
        }
        Ok(())
    }
}

/// A header bucket as read: each label with its value's encoding, in the
/// order the message has them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeaderMap<'a> {
    entries: Vec<(Label<'a>, &'a [u8])>,
}

impl<'a> HeaderMap<'a> {
    /// The encoded value under `label`, if present.
    #[must_use]
    pub fn get(&self, label: Label<'_>) -> Option<&'a [u8]> {
        self.entries
            .iter()
            .find(|(l, _)| *l == label)
            .map(|(_, v)| *v)
    }

    /// The value under `label`, decoded, if present.
    #[must_use]
    pub fn item(&self, label: Label<'_>) -> Option<Item<'a>> {
        // Every value was checked when the message was read, in a mode no
        // looser than this.
        self.get(label)
            .and_then(|v| cbor::read_one_with(v, cbor::Mode::WellFormed).ok())
    }

    /// Every label and encoded value.
    pub fn iter(&self) -> impl Iterator<Item = &(Label<'a>, &'a [u8])> {
        self.entries.iter()
    }

    /// How many headers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn contains(&self, label: Label<'_>) -> bool {
        self.get(label).is_some()
    }
}

/// The `Sig_structure` for a COSE_Sign1, encoded: the bytes that are signed
/// (RFC 9052 section 4.4).
///
/// `["Signature1", protected, external_aad, payload]`, with `protected` the
/// serialized protected header exactly as the message carries it.
#[must_use]
pub fn sig_structure(protected: &[u8], external_aad: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut e = Encoder::new();
    e.array(4)
        .text("Signature1")
        .bytes(protected)
        .bytes(external_aad)
        .bytes(payload);
    e.finish()
}

/// Sign `payload` into a tagged COSE_Sign1 that carries it, with `x5chain`
/// (leaf first; empty for none) in the protected header.
///
/// [`Sign1Builder`] adds other headers.
pub fn sign1(
    payload: &[u8],
    signer: &dyn Signer,
    alg: Algorithm,
    x5chain: &[&[u8]],
    external_aad: &[u8],
    rng: &mut dyn RandomSource,
) -> Result<Vec<u8>> {
    Sign1Builder::new(alg)
        .x5chain(x5chain)
        .external_aad(external_aad)
        .sign(payload, signer, rng)
}

/// [`sign1`], with the payload detached: the message carries `nil` in its
/// place, and the verifier supplies it.
pub fn sign1_detached(
    payload: &[u8],
    signer: &dyn Signer,
    alg: Algorithm,
    x5chain: &[&[u8]],
    external_aad: &[u8],
    rng: &mut dyn RandomSource,
) -> Result<Vec<u8>> {
    Sign1Builder::new(alg)
        .x5chain(x5chain)
        .external_aad(external_aad)
        .sign_detached(payload, signer, rng)
}

/// A COSE_Sign1 with headers of the caller's choosing.
///
/// `alg` is always in the protected header, and the builder writes it; so is
/// `x5chain`, given, since a chain the signature does not cover could be
/// swapped. `kid` goes in the protected header too. Other headers go where
/// the caller puts them, under integer or text labels. `crit` is not
/// written. Every map is written in deterministic order whatever order the
/// headers were added in, and the output is always tagged 18.
#[derive(Debug, Clone)]
pub struct Sign1Builder<'a> {
    alg: Algorithm,
    x5chain: &'a [&'a [u8]],
    kid: Option<&'a [u8]>,
    protected: Vec<(Label<'a>, Value<'a>)>,
    unprotected: Vec<(Label<'a>, Value<'a>)>,
    external_aad: &'a [u8],
}

impl<'a> Sign1Builder<'a> {
    /// A message under `alg`, with no other header yet.
    #[must_use]
    pub fn new(alg: Algorithm) -> Self {
        Self {
            alg,
            x5chain: &[],
            kid: None,
            protected: Vec::new(),
            unprotected: Vec::new(),
            external_aad: &[],
        }
    }

    /// The signer's certificates, DER, leaf first, for `x5chain`. One is
    /// written as a byte string and several as an array, as RFC 9360 says;
    /// none writes no header.
    #[must_use]
    pub fn x5chain(mut self, chain: &'a [&'a [u8]]) -> Self {
        self.x5chain = chain;
        self
    }

    /// A key identifier, for `kid`.
    #[must_use]
    pub fn kid(mut self, kid: &'a [u8]) -> Self {
        self.kid = Some(kid);
        self
    }

    /// A header the signature covers.
    #[must_use]
    pub fn protected(mut self, label: Label<'a>, value: Value<'a>) -> Self {
        self.protected.push((label, value));
        self
    }

    /// A header the signature does not cover, such as a countersignature or
    /// timestamp over the signature itself.
    #[must_use]
    pub fn unprotected(mut self, label: Label<'a>, value: Value<'a>) -> Self {
        self.unprotected.push((label, value));
        self
    }

    /// Data the signature covers that the message does not carry (RFC 9052
    /// section 4.3). The verifier must supply the same bytes.
    #[must_use]
    pub fn external_aad(mut self, aad: &'a [u8]) -> Self {
        self.external_aad = aad;
        self
    }

    /// Sign, the message carrying `payload`.
    pub fn sign(
        &self,
        payload: &[u8],
        signer: &dyn Signer,
        rng: &mut dyn RandomSource,
    ) -> Result<Vec<u8>> {
        self.build(payload, true, signer, rng)
    }

    /// Sign, the message carrying `nil` where `payload` would be.
    pub fn sign_detached(
        &self,
        payload: &[u8],
        signer: &dyn Signer,
        rng: &mut dyn RandomSource,
    ) -> Result<Vec<u8>> {
        self.build(payload, false, signer, rng)
    }

    /// The protected and unprotected maps, encoded.
    fn headers(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut protected: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut unprotected: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();

        let mut alg = Encoder::new();
        alg.int(self.alg.value());
        protected.push((label_bytes(Label::Int(ALG)), alg.finish()));
        match self.x5chain {
            [] => {}
            [leaf] => {
                let mut e = Encoder::new();
                e.bytes(leaf);
                protected.push((label_bytes(Label::Int(X5CHAIN)), e.finish()));
            }
            chain => {
                let mut e = Encoder::new();
                e.array(chain.len());
                for cert in chain {
                    e.bytes(cert);
                }
                protected.push((label_bytes(Label::Int(X5CHAIN)), e.finish()));
            }
        }
        if let Some(kid) = self.kid {
            let mut e = Encoder::new();
            e.bytes(kid);
            protected.push((label_bytes(Label::Int(KID)), e.finish()));
        }

        for (bucket, given) in [
            (&mut protected, &self.protected),
            (&mut unprotected, &self.unprotected),
        ] {
            for (label, value) in given {
                // `alg` and `x5chain` have their own methods, and `crit` is
                // not written: a header listed there that this module then
                // wrote would be one it claims to understand without doing so.
                ensure!(
                    !matches!(label, Label::Int(ALG | CRIT | KID | X5CHAIN)),
                    InvalidParameter,
                    "alg, crit, kid and x5chain are set through their own methods"
                );
                let mut e = Encoder::new();
                value.encode(&mut e)?;
                bucket.push((label_bytes(*label), e.finish()));
            }
        }

        // Deterministic order, and no label twice, across both buckets.
        protected.sort_by(|a, b| a.0.cmp(&b.0));
        unprotected.sort_by(|a, b| a.0.cmp(&b.0));
        let mut all: Vec<&[u8]> = protected
            .iter()
            .chain(unprotected.iter())
            .map(|(k, _)| &k[..])
            .collect();
        all.sort();
        ensure!(
            all.windows(2).all(|w| w[0] != w[1]),
            InvalidParameter,
            "a header label appears twice"
        );

        let write = |entries: &[(Vec<u8>, Vec<u8>)]| {
            let mut e = Encoder::new();
            e.map(entries.len());
            let mut out = e.finish();
            for (k, v) in entries {
                out.extend_from_slice(k);
                out.extend_from_slice(v);
            }
            out
        };
        Ok((write(&protected), write(&unprotected)))
    }

    fn build(
        &self,
        payload: &[u8],
        attached: bool,
        signer: &dyn Signer,
        rng: &mut dyn RandomSource,
    ) -> Result<Vec<u8>> {
        ic_core::module::operational()?;
        let algorithm = self.alg.signature_algorithm();
        ensure!(
            signer.algorithms().contains(&algorithm),
            InvalidParameter,
            "the signer does not sign with this algorithm"
        );
        check_key(self.alg, &PublicKey::from_spki(signer.public_key())?)?;

        let (protected, unprotected) = self.headers()?;
        let to_be_signed = sig_structure(&protected, self.external_aad, payload);

        let mut raw = alloc::vec![0u8; algorithm.max_signature_len()];
        let len = signer.sign(algorithm, &to_be_signed, rng, &mut raw)?;
        let raw = &raw[..len];
        let mut fixed = [0u8; 132];
        let signature = match self.alg.ecdsa_scalar_len() {
            // The signer speaks DER, which COSE does not.
            Some(n) => {
                ic_pkix::ecdsa_signature::from_der(raw, &mut fixed[..2 * n])?;
                &fixed[..2 * n]
            }
            None => raw,
        };

        let mut e = Encoder::new();
        e.tag(TAG).array(4).bytes(&protected);
        let mut out = e.finish();
        out.extend_from_slice(&unprotected);
        let mut e = Encoder::new();
        if attached {
            e.bytes(payload);
        } else {
            e.null();
        }
        e.bytes(signature);
        out.extend_from_slice(&e.finish());
        Ok(out)
    }
}

fn label_bytes(label: Label<'_>) -> Vec<u8> {
    let mut e = Encoder::new();
    label.encode(&mut e);
    e.finish()
}

/// The key must be the type `alg` names, and an RSA key at least 2048 bits
/// (RFC 8230 section 2).
fn check_key(alg: Algorithm, key: &PublicKey<'_>) -> Result<()> {
    ensure!(
        key.supports(alg.signature_algorithm()),
        InvalidParameter,
        "the key is not of the type the cose algorithm names"
    );
    if let Some(bits) = key.rsa_bits() {
        ensure!(
            bits >= 2048,
            InvalidParameter,
            "rsa keys for cose must be at least 2048 bits"
        );
    }
    Ok(())
}

/// A COSE_Sign1, read and checked for structure, and not yet verified.
///
/// Nothing in it is to be trusted until [`verify1`] or [`verify1_with`] has
/// accepted it; it is here so that a key can be chosen from its headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sign1<'a> {
    alg: Algorithm,
    tagged: bool,
    protected_bytes: &'a [u8],
    protected: HeaderMap<'a>,
    unprotected: HeaderMap<'a>,
    kid: Option<&'a [u8]>,
    x5chain: Vec<&'a [u8]>,
    x5chain_protected: bool,
    payload: Option<&'a [u8]>,
    signature: &'a [u8],
    signature_encoded: &'a [u8],
}

fn bad<T>(context: &'static str) -> Result<T> {
    Err(ic_core::Error::new(
        ic_core::ErrorKind::MalformedEncoding,
        context,
    ))
}

fn read_map(mut seq: cbor::Seq<'_>) -> Result<HeaderMap<'_>> {
    let mut entries = Vec::with_capacity(seq.len());
    while let Some((key, _)) = seq.next_item()? {
        let label = match key {
            Item::Text(t) => Label::Text(t),
            other => match other.as_i64() {
                Some(i) => Label::Int(i),
                None => return bad("cose header label is not an integer or text"),
            },
        };
        let Some((_, value)) = seq.next_item()? else {
            return bad("cose header without a value");
        };
        entries.push((label, value));
    }
    Ok(HeaderMap { entries })
}

impl<'a> Sign1<'a> {
    /// Read a COSE_Sign1, tagged or not, in any well-formed encoding.
    ///
    /// `MalformedEncoding` for anything that is not one, or that breaks a
    /// rule the [module](self) lists; `Unsupported` for an `alg` not
    /// implemented here.
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        Self::parse_with(bytes, cbor::Mode::WellFormed)
    }

    /// [`parse`](Self::parse), reading the whole message, protected header
    /// included, in `mode`.
    pub fn parse_with(bytes: &'a [u8], mode: cbor::Mode) -> Result<Self> {
        let mut item = cbor::read_one_with(bytes, mode)?;
        let mut tagged = false;
        if let Item::Tag(number, inner) = item {
            ensure!(number == TAG, MalformedEncoding, "not a cose_sign1 tag");
            item = cbor::read_one_with(inner, mode)?;
            tagged = true;
        }
        let Item::Array(mut fields) = item else {
            return bad("cose_sign1 is not an array");
        };
        ensure!(
            fields.len() == 4,
            MalformedEncoding,
            "cose_sign1 is not four fields"
        );
        let mut next = || -> Result<(Item<'a>, &'a [u8])> {
            match fields.next_item()? {
                Some(read) => Ok(read),
                None => bad("cose_sign1 is not four fields"),
            }
        };
        let (Item::Bytes(protected_bytes), _) = next()? else {
            return bad("cose protected header is not a byte string");
        };
        let (Item::Map(unprotected), _) = next()? else {
            return bad("cose unprotected header is not a map");
        };
        let payload = match next()?.0 {
            Item::Bytes(p) => Some(p),
            Item::Null => None,
            _ => return bad("cose payload is neither a byte string nor nil"),
        };
        let (Item::Bytes(signature), signature_encoded) = next()? else {
            return bad("cose signature is not a byte string");
        };

        // RFC 9052 section 3: an empty protected header may be a zero-length
        // string or an empty map; either way it has no `alg`, which is
        // refused below.
        let protected = if protected_bytes.is_empty() {
            HeaderMap::default()
        } else {
            match cbor::read_one_with(protected_bytes, mode)? {
                Item::Map(seq) => read_map(seq)?,
                _ => return bad("cose protected header is not a map"),
            }
        };
        let unprotected = read_map(unprotected)?;

        // Within a bucket the decoder has refused a repeated key, compared as
        // a value whatever its head; across the two, RFC 9052 section 3 says
        // to check, and this does.
        for (label, _) in unprotected.iter() {
            ensure!(
                !protected.contains(*label),
                MalformedEncoding,
                "cose header label in both buckets"
            );
        }

        ensure!(
            !unprotected.contains(Label::Int(ALG)),
            MalformedEncoding,
            "cose alg must be protected"
        );
        ensure!(
            !unprotected.contains(Label::Int(CRIT)),
            MalformedEncoding,
            "cose crit must be protected"
        );
        let alg = match protected.item(Label::Int(ALG)) {
            Some(v) => match v.as_i64() {
                Some(value) => Algorithm::from_value(value)
                    .ok_or_else(|| err!(Unsupported, "cose algorithm not implemented"))?,
                None => return bad("cose alg is not an integer"),
            },
            None => return bad("cose message has no protected alg"),
        };

        let kid = match protected
            .item(Label::Int(KID))
            .or_else(|| unprotected.item(Label::Int(KID)))
        {
            None => None,
            Some(Item::Bytes(k)) => Some(k),
            Some(_) => return bad("cose kid is not a byte string"),
        };

        let (chain, x5chain_protected) = match protected.item(Label::Int(X5CHAIN)) {
            Some(v) => (Some(v), true),
            None => (unprotected.item(Label::Int(X5CHAIN)), false),
        };
        let mut x5chain = Vec::new();
        match chain {
            None => {}
            Some(Item::Bytes(cert)) => x5chain.push(cert),
            // RFC 9360 section 2: `[ 2*certs: bstr ]`. One certificate is a
            // byte string, never an array of one.
            Some(Item::Array(mut certs)) if certs.len() >= 2 => {
                while let Some((cert, _)) = certs.next_item()? {
                    let Item::Bytes(cert) = cert else {
                        return bad("cose x5chain holds a non-byte-string");
                    };
                    x5chain.push(cert);
                }
            }
            Some(_) => return bad("cose x5chain is not a byte string or an array of two or more"),
        }

        Ok(Self {
            alg,
            tagged,
            protected_bytes,
            protected,
            unprotected,
            kid,
            x5chain,
            x5chain_protected,
            payload,
            signature,
            signature_encoded,
        })
    }

    /// The algorithm, from the protected header.
    #[must_use]
    pub fn alg(&self) -> Algorithm {
        self.alg
    }

    /// Whether the message carried tag 18.
    #[must_use]
    pub fn tagged(&self) -> bool {
        self.tagged
    }

    /// `kid`, from whichever bucket held it.
    #[must_use]
    pub fn kid(&self) -> Option<&'a [u8]> {
        self.kid
    }

    /// The certificates in `x5chain`, DER, leaf first, as the message
    /// carried them; empty without one. Not validated: see the
    /// [module](self).
    #[must_use]
    pub fn x5chain(&self) -> &[&'a [u8]] {
        &self.x5chain
    }

    /// Whether `x5chain` was in the protected bucket, where the signature
    /// covers it.
    #[must_use]
    pub fn x5chain_protected(&self) -> bool {
        self.x5chain_protected
    }

    /// The protected header.
    #[must_use]
    pub fn protected(&self) -> &HeaderMap<'a> {
        &self.protected
    }

    /// The protected header as the message serialized it, which is what the
    /// signature covers.
    #[must_use]
    pub fn protected_bytes(&self) -> &'a [u8] {
        self.protected_bytes
    }

    /// The unprotected header, which the signature does not cover.
    #[must_use]
    pub fn unprotected(&self) -> &HeaderMap<'a> {
        &self.unprotected
    }

    /// The payload the message carries, or `None` where it is detached.
    #[must_use]
    pub fn payload(&self) -> Option<&'a [u8]> {
        self.payload
    }

    /// The signature, as the message carries it.
    #[must_use]
    pub fn signature(&self) -> &'a [u8] {
        self.signature
    }

    /// The signature field's whole encoding, the byte string's head
    /// included, exactly as the message carries it: what a C2PA v2
    /// time-stamp covers.
    #[must_use]
    pub fn signature_encoded(&self) -> &'a [u8] {
        self.signature_encoded
    }

    /// RFC 9052 section 3.1: `crit` is a non-empty array of labels, each in
    /// the protected bucket, each understood.
    fn check_crit(&self, understood: &[Label<'_>]) -> Result<()> {
        let Some(crit) = self.protected.item(Label::Int(CRIT)) else {
            return Ok(());
        };
        let Item::Array(mut labels) = crit else {
            return bad("cose crit is not an array");
        };
        ensure!(!labels.is_empty(), MalformedEncoding, "cose crit is empty");
        while let Some((item, _)) = labels.next_item()? {
            let label = match item {
                Item::Text(t) => Label::Text(t),
                other => match other.as_i64() {
                    Some(i) => Label::Int(i),
                    None => return bad("cose crit holds a non-label"),
                },
            };
            ensure!(
                self.protected.contains(label),
                MalformedEncoding,
                "cose crit lists a label not in the protected header"
            );
            let known = matches!(label, Label::Int(i) if UNDERSTOOD.contains(&i))
                || understood.contains(&label);
            ensure!(
                known,
                Unsupported,
                "cose crit lists a header this verifier does not understand"
            );
        }
        Ok(())
    }

    /// Verify the signature with `key`, over `payload`.
    fn verify_with_key(
        &self,
        payload: &[u8],
        external_aad: &[u8],
        key: &PublicKey<'_>,
    ) -> Result<()> {
        ic_core::module::operational()?;
        check_key(self.alg, key)?;
        let to_be_signed = sig_structure(self.protected_bytes, external_aad, payload);
        let signature = self.signature;
        match (self.alg, *key) {
            (Algorithm::Es256, PublicKey::EcP256(pk)) => crate::rejected(
                ic_ec::p256::EcdsaP256Sha256::verify(pk, &to_be_signed, signature),
            ),
            (Algorithm::Es384, PublicKey::EcP384(pk)) => crate::rejected(
                ic_ec::p384::EcdsaP384Sha384::verify(pk, &to_be_signed, signature),
            ),
            (Algorithm::Es512, PublicKey::EcP521(pk)) => crate::rejected(
                ic_ec::p521::EcdsaP521Sha512::verify(pk, &to_be_signed, signature),
            ),
            (alg, key) => crate::verify(alg.signature_algorithm(), &key, &to_be_signed, signature),
        }
    }
}

/// What the caller understands beyond this module.
#[derive(Debug, Clone, Copy, Default)]
pub struct VerifyOptions<'o> {
    /// Header labels a `crit` may list, besides `alg`, `kid` and `x5chain`:
    /// those the caller reads and enforces itself.
    pub understood_critical: &'o [Label<'o>],
    /// Refuse a message that is not in RFC 8949 core deterministic encoding
    /// throughout, both headers included: off by default, since the
    /// signature does not depend on it. See the [module](self).
    pub require_canonical: bool,
}

/// A COSE_Sign1 whose signature verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified<'a> {
    message: Sign1<'a>,
}

impl<'a> Verified<'a> {
    /// The algorithm it was verified under.
    #[must_use]
    pub fn alg(&self) -> Algorithm {
        self.message.alg
    }

    /// `kid`, if present.
    #[must_use]
    pub fn kid(&self) -> Option<&'a [u8]> {
        self.message.kid
    }

    /// The certificates in `x5chain`, DER, leaf first; empty without one.
    /// Not validated: see the [module](self).
    #[must_use]
    pub fn x5chain(&self) -> &[&'a [u8]] {
        &self.message.x5chain
    }

    /// Whether `x5chain` was in the protected bucket.
    #[must_use]
    pub fn x5chain_protected(&self) -> bool {
        self.message.x5chain_protected
    }

    /// The protected header, which the signature covers.
    #[must_use]
    pub fn protected(&self) -> &HeaderMap<'a> {
        &self.message.protected
    }

    /// The unprotected header, which it does not.
    #[must_use]
    pub fn unprotected(&self) -> &HeaderMap<'a> {
        &self.message.unprotected
    }

    /// The payload the message carried, or `None` where it was detached.
    #[must_use]
    pub fn payload(&self) -> Option<&'a [u8]> {
        self.message.payload
    }

    /// The message, as read.
    #[must_use]
    pub fn message(&self) -> &Sign1<'a> {
        &self.message
    }
}

/// Verify a COSE_Sign1 with `key`.
///
/// `detached_payload` is the payload of a message that carries `nil`, and
/// must be `None` for one that carries its own. `external_aad` must be what
/// the signer used, empty for none.
pub fn verify1<'a>(
    bytes: &'a [u8],
    detached_payload: Option<&[u8]>,
    external_aad: &[u8],
    key: &PublicKey<'_>,
) -> Result<Verified<'a>> {
    verify1_with(
        bytes,
        detached_payload,
        external_aad,
        &VerifyOptions::default(),
        |_| Ok(*key),
    )
}

/// Verify a COSE_Sign1 with the key `resolve` chooses from its headers --
/// typically the leaf of its `x5chain`, once the caller has validated the
/// chain.
///
/// The headers `resolve` sees are not yet authenticated. It is called after
/// the message has been read and its headers checked, and before anything is
/// verified.
pub fn verify1_with<'a, 'k, F>(
    bytes: &'a [u8],
    detached_payload: Option<&[u8]>,
    external_aad: &[u8],
    options: &VerifyOptions<'_>,
    resolve: F,
) -> Result<Verified<'a>>
where
    F: FnOnce(&Sign1<'a>) -> Result<PublicKey<'k>>,
{
    ic_core::module::operational()?;
    let mode = if options.require_canonical {
        cbor::Mode::Deterministic
    } else {
        cbor::Mode::WellFormed
    };
    let message = Sign1::parse_with(bytes, mode)?;
    message.check_crit(options.understood_critical)?;
    let payload = match (message.payload, detached_payload) {
        (Some(p), None) => p,
        (None, Some(p)) => p,
        (Some(_), Some(_)) => {
            return Err(err!(
                InvalidParameter,
                "the message carries its payload; pass none detached"
            ))
        }
        (None, None) => {
            return Err(err!(
                InvalidParameter,
                "the payload is detached; pass it to verify"
            ))
        }
    };
    let key = resolve(&message)?;
    message.verify_with_key(payload, external_aad, &key)?;
    Ok(Verified { message })
}

/// The unprotected header label under which C2PA 2.2 section 10.3.2.5.4
/// stores v2 time-stamps. A time-stamp covers the signature, so it cannot be
/// in the protected header, which the signature covers; one found there is
/// refused, not read.
pub const SIG_TST2: &str = "sigTst2";

/// The bytes a C2PA v2 time-stamp's imprint hashes: C2PA 2.2's
/// countersignature `ToBeSigned` for `message`.
///
/// C2PA 2.2 section 10.3.2.5.3 builds a `Sig_structure` with the context
/// `"CounterSignature"` and, as the payload, the value of section
/// 10.3.2.5.2: for a v2 time-stamp, "the value of the `signature` field of
/// the `COSE_Sign1_Tagged` structure", which "includes the entire serialized
/// `bstr`, including the bytes that indicate the major type and the length".
/// Its other elements are those of section 13.2.3: `body_protected` is the
/// protected header as carried, `sign_protected` "is always omitted when
/// using `COSE_Sign1`", and `external_aad` is a zero-length byte string. So,
/// in RFC 9052 section 4.4's form:
///
/// `["CounterSignature", protected, h'', bstr(signature field as encoded)]`
///
/// The spec gives the elements in prose and refers to RFC 8152 for the
/// structure; this reading is checked against a token requested by
/// `scripts/gen_tst_vectors.py`, which builds the same bytes independently.
#[must_use]
pub fn c2pa_timestamp_to_be_signed(message: &Sign1<'_>) -> Vec<u8> {
    let mut e = Encoder::new();
    e.array(4)
        .text("CounterSignature")
        .bytes(message.protected_bytes)
        .bytes(b"")
        .bytes(message.signature_encoded);
    e.finish()
}

/// The RFC 3161 tokens in `message`'s `sigTst2` header, DER, in order; empty
/// without one. Use this to ask whether a message is time-stamped at all,
/// before [`verify_sig_tst2`], which refuses a message that is not.
///
/// C2PA 2.2 section 10.3.2.5.4: `tstContainer = { "tstTokens": [1* tstToken]
/// }`, `tstToken = { "val": bstr }`, in the unprotected header. A container
/// that is not that shape, or a `sigTst2` in the protected header, is
/// `MalformedEncoding`; other keys beside these are ignored.
pub fn sig_tst2_tokens<'a>(message: &Sign1<'a>) -> Result<Vec<&'a [u8]>> {
    ensure!(
        !message.protected.contains(Label::Text(SIG_TST2)),
        MalformedEncoding,
        "sigTst2 is in the protected header; C2PA 2.2 section 10.3.2.5.4 puts it in the unprotected"
    );
    let mut tokens = Vec::new();
    let Some(container) = message.unprotected.item(Label::Text(SIG_TST2)) else {
        return Ok(tokens);
    };
    let Item::Map(mut entries) = container else {
        return bad("sigTst2 is not a map");
    };
    let mut list = None;
    while let Some((key, _)) = entries.next_item()? {
        let Some((value, _)) = entries.next_item()? else {
            return bad("sigTst2 entry without a value");
        };
        if key == Item::Text("tstTokens") {
            list = Some(value);
        }
    }
    let Some(Item::Array(mut list)) = list else {
        return bad("sigTst2 has no tstTokens array");
    };
    ensure!(
        !list.is_empty(),
        MalformedEncoding,
        "sigTst2 tstTokens is empty"
    );
    while let Some((token, _)) = list.next_item()? {
        let Item::Map(mut fields) = token else {
            return bad("sigTst2 tstToken is not a map");
        };
        let mut val = None;
        while let Some((key, _)) = fields.next_item()? {
            let Some((value, _)) = fields.next_item()? else {
                return bad("sigTst2 entry without a value");
            };
            if key == Item::Text("val") {
                val = Some(value);
            }
        }
        let Some(Item::Bytes(der)) = val else {
            return bad("sigTst2 tstToken has no val byte string");
        };
        tokens.push(der);
    }
    Ok(tokens)
}

/// Verify every RFC 3161 token in `message`'s `sigTst2` header as a C2PA v2
/// time-stamp over its signature, [`c2pa_timestamp_to_be_signed`], and
/// return them verified, in order.
///
/// `Ok` means the message is time-stamped: the vector holds at least one
/// verified token. If any token fails, so does the call. A message without
/// `sigTst2` is `InvalidParameter`, as a call missing a required input is,
/// so `verify_sig_tst2(..)?` cannot pass a message no TSA stamped. A
/// `sigTst2` that is malformed, or in the protected header, is
/// `MalformedEncoding` (see [`sig_tst2_tokens`]).
///
/// Where a time-stamp is optional, ask [`sig_tst2_tokens`] first:
///
/// ```
/// # fn stamps(verified: &ic_sig::cose::Verified<'_>) -> ic_core::Result<()> {
/// let message = verified.message();
/// if ic_sig::cose::sig_tst2_tokens(message)?.is_empty() {
///     // Not time-stamped, which this caller accepts: no time to report.
/// } else {
///     let options = ic_sig::tsp::VerifyOptions::default();
///     for stamp in ic_sig::cose::verify_sig_tst2(message, &options)? {
///         ic_sig::tsp::check_time_stamping_eku(stamp.tsa_cert_der)?;
///         // ...and validate stamp.tsa_cert_der to a trust anchor.
///     }
/// }
/// # Ok(())
/// # }
/// ```
///
/// This verifies the time-stamps, not the message: verify the message with
/// [`verify1`] or [`verify1_with`] and pass [`Verified::message`]. The
/// header is unprotected, so the tokens are not covered by the message's
/// signature; each stands on its TSA's. Validating each TSA certificate
/// ([`crate::tsp::Verified::tsa_cert_der`]) to a trust anchor, and its
/// extended key usage, remain the caller's: see [`crate::tsp`].
pub fn verify_sig_tst2<'a>(
    message: &Sign1<'a>,
    options: &crate::tsp::VerifyOptions<'a>,
) -> Result<Vec<crate::tsp::Verified<'a>>> {
    let tokens = sig_tst2_tokens(message)?;
    ensure!(
        !tokens.is_empty(),
        InvalidParameter,
        "the message has no sigTst2 time-stamp"
    );
    let to_be_signed = c2pa_timestamp_to_be_signed(message);
    tokens
        .into_iter()
        .map(|token| crate::tsp::verify(token, &to_be_signed, options))
        .collect()
}

/// RFC 9052 appendix C.2.1: the COSE_Sign1 "Single ECDSA Signature"
/// example, ES256 under the P-256 key with `kid` "11" from appendix C.7.1,
/// as printed at <https://www.rfc-editor.org/rfc/rfc9052.txt>.
const RFC9052_C21: &[u8] = b"d28443a10126a10442313154546869732069732074686520636f6e74656e742e\
58408eb33e4ca31d1c465ab05aac34cc6b23d58fef5c083106c4d25a91aef0b0117e2af9a291aa32e14ab834dc\
56ed2a223444547e01f11d3b0916e5a4c345cacb36";

/// RFC 9052 appendix C.7.1, kid "11": `04 || x || y`.
const RFC9052_KEY_11: &[u8] = b"04bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff\
20138bf82dc1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e";

/// The known-answer test: RFC 9052 appendix C.2.1 must verify, and must not
/// once its external data is changed; a deterministic RFC 9964 ML-DSA-44
/// COSE_Sign1 must round-trip under `ML-DSA-44` (`-48`), and must not once
/// its external data is changed.
///
/// ECDSA signs with a fresh nonce, so a signature cannot be compared; what
/// the published one checks is the reading of the message and the
/// `Sig_structure` this module builds, both of which the signature covers.
/// The ML-DSA-44 check exercises the post-quantum sign/verify path and its
/// RFC 9964 protected-header encoding (`{1: -48}`).
pub fn self_test() -> Result<()> {
    let mut message = [0u8; 98];
    ic_core::codec::hex_decode(RFC9052_C21, &mut message)?;
    let mut point = [0u8; 65];
    ic_core::codec::hex_decode(RFC9052_KEY_11, &mut point)?;
    let key = PublicKey::EcP256(&point);
    let ok = verify1(&message, None, b"", &key)
        .is_ok_and(|v| v.alg() == Algorithm::Es256 && v.kid() == Some(b"11"));
    ensure!(ok, SelfTestFailed, "cose-sign1");
    ensure!(
        verify1(&message, None, b"\x00", &key).is_err(),
        SelfTestFailed,
        "cose-sign1"
    );

    self_test_ml_dsa_44()
}

/// Deterministic RFC 9964 ML-DSA-44 self-test: derive from a fixed seed, sign
/// a COSE_Sign1 through [`Sign1Builder`] with zero hedging randomness, verify
/// it through [`verify1`], check the RFC 9964 `{1: -48}` protected header,
/// and confirm that modified external data is refused.
#[inline(never)]
fn self_test_ml_dsa_44() -> Result<()> {
    struct ZeroRng;
    impl RandomSource for ZeroRng {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            out.fill(0);
            Ok(())
        }
    }

    let seed = [0x44u8; 32];
    let mut pkcs8 = ic_core::Zeroizing::new([0u8; 64]);
    let n = ic_pkix::MlDsaPrivateKey::Seed {
        set: ic_pkix::MlDsaParameterSet::MlDsa44,
        seed: &seed,
    }
    .to_der(pkcs8.get_mut())
    .map_err(|_| err!(SelfTestFailed, "cose-sign1"))?;
    let signer = crate::SoftwareSigner::from_pkcs8(&pkcs8.get()[..n])
        .map_err(|_| err!(SelfTestFailed, "cose-sign1"))?;
    let payload = b"cose-ml-dsa-44";
    let mut rng = ZeroRng;
    let signed = Sign1Builder::new(Algorithm::MlDsa44)
        .sign(payload, &signer, &mut rng)
        .map_err(|_| err!(SelfTestFailed, "cose-sign1"))?;
    let key = PublicKey::from_spki(signer.public_key())
        .map_err(|_| err!(SelfTestFailed, "cose-sign1"))?;
    let ok = verify1(&signed, None, b"", &key).is_ok_and(|v| {
        v.alg() == Algorithm::MlDsa44
            && v.message().protected_bytes() == [0xa1, 0x01, 0x38, 0x2f]
            && v.payload() == Some(&payload[..])
            && v.message().signature().len() == ic_mldsa::sign44::SIGNATURE_LEN
    });
    ensure!(ok, SelfTestFailed, "cose-sign1");
    ensure!(
        verify1(&signed, None, b"\x00", &key).is_err(),
        SelfTestFailed,
        "cose-sign1"
    );
    Ok(())
}

#[cfg(test)]
mod tests;
