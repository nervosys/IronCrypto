//! Identities: a key that signs and a key that agrees, bound together by a
//! signature, with the private halves held wherever an
//! `ic_core::sig::Signer` and a [`KeyAgreement`] keep them.
//!
//! For the CNSA 2.0 suite the signing key is ECDSA P-384 (with SHA-384) and
//! the agreement key ECDH P-384; for the X25519 suite, Ed25519 and X25519.
//!
//! This is the deviation from Signal's PQXDH: there one X25519 key does both
//! jobs, signing through XEdDSA. Here the two jobs have two keys, and
//! [`IdentityPublic`] carries the signing key's signature over the agreement
//! key so that nobody can pair one person's signing key with another's
//! agreement key. Neither suite relies on XEdDSA's single-key design; the
//! CNSA suite substitutes ECDSA P-384 for Ed25519 in exactly the places the
//! X25519 suite uses Ed25519.

use crate::agreement::{AgreementAlgorithm, KeyAgreement};
use crate::kdf::Labels;
use crate::suite::{same_suite, Suite};
use crate::wire::{key32, Key32, Reader, SecretBytes, Writer};
use alloc::vec::Vec;
use ic_core::sig::{Custody, SignatureAlgorithm, Signer};
use ic_core::traits::{RandomSource, SignatureScheme};
use ic_core::{ensure, ErrorKind, Result, Zeroizing};
use ic_ec::p384::{EcdhP384, EcdsaP384Sha384};
use ic_ec::{Ed25519, Ed25519VerifyKey, X25519};
use ic_pkix::{KeyAlgorithm, PublicKeyInfo};

/// The DER prefix of an Ed25519 `SubjectPublicKeyInfo` (RFC 8410 section 4).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
/// The DER prefix of an X25519 `SubjectPublicKeyInfo` (RFC 8410 section 4).
const X25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00,
];

/// `EncodeEC`'s type byte for an X25519 key (PQXDH section 2.1: chosen by the
/// implementer; these differ from every value Signal uses).
pub(crate) const TYPE_X25519: u8 = 0x21;
/// `EncodeEC`'s type byte for an Ed25519 key.
pub(crate) const TYPE_ED25519: u8 = 0x22;
/// `EncodeKEM`'s type byte for an ML-KEM-1024 key (both suites).
pub(crate) const TYPE_MLKEM1024: u8 = 0x23;
/// `EncodeEC`'s type byte for a P-384 agreement key (SEC1 uncompressed).
pub(crate) const TYPE_P384: u8 = 0x24;
/// `EncodeEC`'s type byte for an ECDSA P-384 key (SEC1 uncompressed).
pub(crate) const TYPE_ECDSA_P384: u8 = 0x25;

/// The longest DER `Ecdsa-Sig-Value` for P-384.
const ECDSA_P384_DER_MAX: usize = 104;

/// The raw key inside a 44-byte SPKI with the given prefix.
fn spki_key(spki: &[u8], prefix: &[u8; 12]) -> Result<Vec<u8>> {
    ensure!(
        spki.len() == 44 && spki[..12] == prefix[..],
        InvalidParameter,
        "ic-ratchet: identity key is not of the expected algorithm"
    );
    Ok(spki[12..].to_vec())
}

/// The SEC1 point inside a P-384 `SubjectPublicKeyInfo`.
fn spki_p384(spki: &[u8]) -> Result<Vec<u8>> {
    match PublicKeyInfo::from_der(spki) {
        Ok(PublicKeyInfo::Ec {
            algorithm: KeyAlgorithm::EcP384,
            point,
        }) if point.len() == 97 => Ok(point.to_vec()),
        _ => Err(ic_core::err!(
            InvalidParameter,
            "ic-ratchet: identity key is not a P-384 key"
        )),
    }
}

fn spki_25519(prefix: &[u8; 12], key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(44);
    out.extend_from_slice(prefix);
    out.extend_from_slice(key);
    out
}

fn spki_of_p384(point: &[u8]) -> Result<Vec<u8>> {
    let mut buf = [0u8; 160];
    let n = PublicKeyInfo::Ec {
        algorithm: KeyAlgorithm::EcP384,
        point,
    }
    .to_der(&mut buf)?;
    Ok(buf[..n].to_vec())
}

/// Verify a suite signature in its wire form, as an `AuthenticationFailed`
/// refusal: Ed25519, or ECDSA P-384 with SHA-384 as fixed-width `r || s` in
/// low-`s` form.
pub(crate) fn verify_signature(
    suite: Suite,
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    ensure!(
        public.len() == suite.sign_public_len() && signature.len() == suite.signature_len(),
        AuthenticationFailed,
        "ic-ratchet: signature or key length"
    );
    match suite {
        Suite::X25519 => {
            let mut pk = [0u8; 32];
            pk.copy_from_slice(public);
            let mut sig = [0u8; 64];
            sig.copy_from_slice(signature);
            // Ed25519 tells a malformed `R`, an unreduced `S` or a bad key
            // (`MalformedEncoding`) from a wrong signature; this function
            // promises one refusal for all of them, as the ECDSA arm gives.
            Ed25519VerifyKey::from_bytes(&pk)
                .and_then(|k| k.verify(message, &sig))
                .map_err(|e| {
                    if e.kind() == ErrorKind::ModuleErrorState {
                        e
                    } else {
                        ic_core::err!(AuthenticationFailed, "ic-ratchet: Ed25519 signature")
                    }
                })
        }
        Suite::Cnsa2 => {
            // Signatures here are always made in low-s form (`Identity::sign`
            // normalises), so a high-s one is refused: each signature has one
            // encoding, and a third party cannot re-encode one.
            ensure!(
                EcdsaP384Sha384::has_low_s(signature).unwrap_or(false),
                AuthenticationFailed,
                "ic-ratchet: ECDSA P-384 signature not in low-s form"
            );
            <EcdsaP384Sha384 as SignatureScheme>::verify(public, message, signature).map_err(|e| {
                if e.kind() == ErrorKind::ModuleErrorState {
                    e
                } else {
                    ic_core::err!(AuthenticationFailed, "ic-ratchet: ECDSA P-384 signature")
                }
            })
        }
    }
}

/// An identity's public half: both keys and the binding signature, of one
/// suite.
#[derive(Clone, PartialEq, Eq)]
pub struct IdentityPublic {
    suite: Suite,
    sign: Vec<u8>,
    agree: Vec<u8>,
    binding: Vec<u8>,
}

impl core::fmt::Debug for IdentityPublic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "IdentityPublic({} ", self.suite.id())?;
        for b in self.sign.iter().skip(1).take(8) {
            write!(f, "{b:02x}")?;
        }
        write!(f, "..)")
    }
}

impl IdentityPublic {
    /// Encoded length for `suite`: the suite byte, the signing key, the
    /// agreement key and the binding signature. 291 bytes for the CNSA suite
    /// (1 + 97 + 97 + 96), 129 for the X25519 suite (1 + 32 + 32 + 64).
    pub const fn encoded_len(suite: Suite) -> usize {
        1 + suite.sign_public_len() + suite.ec_public_len() + suite.signature_len()
    }

    /// Parse, and verify the binding signature. An identity whose agreement
    /// key its signing key did not sign is refused with
    /// `AuthenticationFailed`; an unknown suite byte with `MalformedEncoding`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let id = Self::read(&mut r)?;
        r.finish()?;
        Ok(id)
    }

    /// Read one identity from `r`, verifying its binding.
    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        let suite = Suite::from_code(r.u8()?)?;
        let id = Self {
            suite,
            sign: r.vec(suite.sign_public_len())?,
            agree: r.vec(suite.ec_public_len())?,
            binding: r.vec(suite.signature_len())?,
        };
        id.verify_binding()?;
        Ok(id)
    }

    fn verify_binding(&self) -> Result<()> {
        verify_signature(
            self.suite,
            &self.sign,
            &binding_message(self.suite, &self.sign, &self.agree),
            &self.binding,
        )
    }

    /// The encoding: `u8 suite code || signing key || agreement key ||
    /// binding signature`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::encoded_len(self.suite));
        out.push(self.suite.code());
        out.extend_from_slice(&self.sign);
        out.extend_from_slice(&self.agree);
        out.extend_from_slice(&self.binding);
        out
    }

    /// The identity's suite.
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// The signing key, which signs this identity's prekeys: ECDSA P-384
    /// (SEC1 uncompressed, 97 bytes) or Ed25519 (32 bytes).
    pub fn signing_key(&self) -> &[u8] {
        &self.sign
    }

    /// The agreement key, which takes part in PQXDH's DH1 and DH2: P-384
    /// (SEC1 uncompressed, 97 bytes) or X25519 (32 bytes).
    pub fn agreement_key(&self) -> &[u8] {
        &self.agree
    }

    /// Whether this is the same identity as `other`: same suite and both keys
    /// equal. The binding signature is not compared, so two encodings of one
    /// identity (an ECDSA signer may sign the binding twice differently) are
    /// the same identity.
    pub fn same_keys(&self, other: &IdentityPublic) -> bool {
        self.suite == other.suite && self.sign == other.sign && self.agree == other.agree
    }

    /// Verify a signature made by [`Identity::sign_labelled`] with the same
    /// `label` over the same `message`.
    ///
    /// The signature is in the suite's wire form: Ed25519's 64 bytes, or
    /// ECDSA P-384's fixed-width `r || s` in low-`s` form, a high-`s` one
    /// being refused. Any failure, a wrong label or length included, is
    /// `AuthenticationFailed`, except a label outside 1 to 255 bytes, which
    /// is `InvalidParameter`.
    pub fn verify_labelled(&self, label: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
        let m = labelled_message(self.suite, label, message)?;
        verify_signature(self.suite, &self.sign, &m, signature)
    }

    /// `EncodeEC(IK_sign) || EncodeEC(IK_agree)`, the identity's part of AD and
    /// the transcript.
    pub(crate) fn encode_keys(&self, w: &mut Writer) {
        w.u8(self.suite.type_sign())
            .raw(&self.sign)
            .u8(self.suite.type_agree())
            .raw(&self.agree);
    }
}

pub(crate) fn binding_message(suite: Suite, sign: &[u8], agree: &[u8]) -> Vec<u8> {
    let labels: &Labels = suite.labels();
    let mut m = Vec::with_capacity(labels.binding.len() + 2 + sign.len() + agree.len());
    m.extend_from_slice(labels.binding);
    m.push(suite.type_sign());
    m.extend_from_slice(sign);
    m.push(suite.type_agree());
    m.extend_from_slice(agree);
    m
}

/// The prefix of every application signature
/// ([`Identity::sign_labelled`]). No string ic-ratchet signs for itself
/// starts with it, and it starts with none of them, so an application's
/// signature can never be taken for a binding, a prekey, a mailbox key or an
/// identity set, nor one of those for an application's.
pub(crate) const APPLICATION_PREFIX: &[u8] = b"IronCrypto-ic-ratchet-v1 application signature";

/// The longest label [`Identity::sign_labelled`] accepts.
pub const MAX_SIGNATURE_LABEL: usize = 255;

/// `APPLICATION_PREFIX || u8 len || suite id || u8 len || label || message`.
///
/// Both lengths are written, so the label ends where its length says and
/// moving bytes between label and message changes what is signed. The suite
/// id is written too, though a key belongs to one suite already.
fn labelled_message(suite: Suite, label: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        !label.is_empty() && label.len() <= MAX_SIGNATURE_LABEL,
        InvalidParameter,
        "ic-ratchet: a signature label is 1 to 255 bytes"
    );
    let id = suite.id().as_bytes();
    let mut m =
        Vec::with_capacity(APPLICATION_PREFIX.len() + 2 + id.len() + label.len() + message.len());
    m.extend_from_slice(APPLICATION_PREFIX);
    m.push(id.len() as u8);
    m.extend_from_slice(id);
    m.push(label.len() as u8);
    m.extend_from_slice(label);
    m.extend_from_slice(message);
    Ok(m)
}

/// A local identity whose private keys are reached through a [`Signer`] and
/// a [`KeyAgreement`]: IronKeys' providers, or a [`SoftwareIdentity`].
pub struct Identity<'k> {
    signer: &'k dyn Signer,
    agreer: &'k dyn KeyAgreement,
    public: IdentityPublic,
}

impl core::fmt::Debug for Identity<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Identity")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl<'k> Identity<'k> {
    /// Build an identity from its two key holders, signing the binding.
    ///
    /// The agreer's algorithm picks the suite: [`AgreementAlgorithm::EcdhP384`]
    /// the CNSA suite, whose signer must offer ECDSA P-384 with SHA-384;
    /// [`AgreementAlgorithm::X25519`] the X25519 suite, whose signer must offer
    /// Ed25519. Each public key is read from its `SubjectPublicKeyInfo`. The
    /// binding signature is checked after it is made, so a holder that signs
    /// wrongly is caught here rather than by a peer.
    pub fn new(
        signer: &'k dyn Signer,
        agreer: &'k dyn KeyAgreement,
        rng: &mut dyn RandomSource,
    ) -> Result<Self> {
        let suite = match agreer.algorithm() {
            AgreementAlgorithm::EcdhP384 => Suite::Cnsa2,
            AgreementAlgorithm::X25519 => Suite::X25519,
        };
        ensure!(
            signer.algorithms().contains(&suite.signature_algorithm()),
            InvalidParameter,
            "ic-ratchet: the identity signer does not offer the suite's signature algorithm"
        );
        let (sign, agree) = match suite {
            Suite::X25519 => (
                spki_key(signer.public_key(), &ED25519_SPKI_PREFIX)?,
                spki_key(agreer.public_key(), &X25519_SPKI_PREFIX)?,
            ),
            Suite::Cnsa2 => (
                spki_p384(signer.public_key())?,
                spki_p384(agreer.public_key())?,
            ),
        };
        let mut id = Self {
            signer,
            agreer,
            public: IdentityPublic {
                suite,
                sign,
                agree,
                binding: Vec::new(),
            },
        };
        let message = binding_message(suite, &id.public.sign, &id.public.agree);
        let binding = id.sign(&message, rng)?;
        verify_signature(suite, &id.public.sign, &message, &binding)?;
        id.public.binding = binding;
        Ok(id)
    }

    /// The public half.
    pub fn public(&self) -> &IdentityPublic {
        &self.public
    }

    /// The identity's suite.
    pub fn suite(&self) -> Suite {
        self.public.suite
    }

    /// Sign an application's `message` under `label` with the identity key,
    /// through the identity's [`Signer`], so keys held by IronKeys sign
    /// without leaving it.
    ///
    /// What is signed is `message` behind a prefix no signature ic-ratchet
    /// makes for itself carries, the suite id and the length-prefixed label:
    /// a signature here cannot stand for a prekey, a binding or an identity
    /// set, and one made under one label does not verify under another.
    /// Choose a label per purpose and version, such as `b"IronChat contact
    /// card v6"`. The output is the suite's wire form, as
    /// [`IdentityPublic::verify_labelled`] takes it; the signature is checked
    /// before it is returned. A label outside 1 to
    /// [`MAX_SIGNATURE_LABEL`] bytes is `InvalidParameter`.
    ///
    /// The separation holds for signatures made through ic-ratchet. The
    /// [`Signer`] behind an identity (a [`SoftwareIdentity`], or a key in
    /// IronKeys) signs whatever bytes it is given, so code that calls it
    /// directly can make signatures this separation does not cover.
    pub fn sign_labelled(
        &self,
        label: &[u8],
        message: &[u8],
        rng: &mut dyn RandomSource,
    ) -> Result<Vec<u8>> {
        let suite = self.public.suite;
        let m = labelled_message(suite, label, message)?;
        let signature = self.sign(&m, rng)?;
        verify_signature(suite, &self.public.sign, &m, &signature)?;
        Ok(signature)
    }

    /// A signature by the identity key in the suite's wire form: Ed25519's 64
    /// bytes, or ECDSA P-384's fixed-width `r || s`, converted from the
    /// signer's DER and put in low-`s` form so the bytes are canonical.
    pub(crate) fn sign(&self, message: &[u8], rng: &mut dyn RandomSource) -> Result<Vec<u8>> {
        let suite = self.public.suite;
        let algorithm = suite.signature_algorithm();
        match suite {
            Suite::X25519 => {
                let mut sig = [0u8; 64];
                let n = self.signer.sign(algorithm, message, rng, &mut sig)?;
                ensure!(n == 64, Internal, "ic-ratchet: Ed25519 signature length");
                Ok(sig.to_vec())
            }
            Suite::Cnsa2 => {
                let mut der = [0u8; ECDSA_P384_DER_MAX];
                let n = self.signer.sign(algorithm, message, rng, &mut der)?;
                ensure!(
                    n <= der.len(),
                    Internal,
                    "ic-ratchet: ECDSA signature length"
                );
                let mut sig = [0u8; 96];
                ic_pkix::ecdsa_signature::from_der(&der[..n], &mut sig)?;
                EcdsaP384Sha384::normalize_s(&mut sig)?;
                Ok(sig.to_vec())
            }
        }
    }

    /// Agreement between the identity key and `peer`, whose key the caller
    /// has already put through a software agreement (which validates it).
    pub(crate) fn agree(&self, peer: &[u8]) -> Result<SecretBytes> {
        let suite = self.public.suite;
        let len = suite.dh_len();
        let mut out = SecretBytes::new(alloc::vec![0u8; len]);
        let n = self.agreer.agree(peer, out.as_mut_slice_crate())?;
        ensure!(n == len, Internal, "ic-ratchet: agreement output length");
        if suite == Suite::X25519 {
            // A provider that does not refuse a small-order peer is caught
            // here. Whether the output is all zero is all this reveals.
            ensure!(
                ic_core::ct::eq(&out[..], &[0u8; 32]).unwrap_u8() == 0,
                InvalidParameter,
                "ic-ratchet: all-zero X25519 output"
            );
        }
        Ok(out)
    }
}

/// The private keys of a [`SoftwareIdentity`].
enum Keys {
    /// An Ed25519 seed and an X25519 secret.
    X25519 { ed_seed: Key32, x_secret: Key32 },
    /// An ECDSA P-384 scalar and an ECDH P-384 scalar, big-endian.
    Cnsa2 {
        ecdsa: Zeroizing<[u8; 48]>,
        ecdh: Zeroizing<[u8; 48]>,
    },
}

/// An identity held in memory.
///
/// For tests, for agents without a key store, and for the identity a new
/// device receives by provisioning. It implements [`Signer`] and
/// [`KeyAgreement`], so an [`Identity`] built on it behaves exactly as one
/// built on IronKeys.
pub struct SoftwareIdentity {
    keys: Keys,
    sign_spki: Vec<u8>,
    agree_spki: Vec<u8>,
}

impl core::fmt::Debug for SoftwareIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SoftwareIdentity({}, ..)", self.suite().id())
    }
}

/// A uniformly random P-384 scalar in `[1, n)`, by rejection: a draw is out
/// of range with probability below `2^-189`, and a rejected draw is
/// discarded, so the loop reveals nothing about the scalar kept.
fn random_p384_scalar(rng: &mut dyn RandomSource) -> Result<Zeroizing<[u8; 48]>> {
    let mut d = Zeroizing::new([0u8; 48]);
    let mut public = [0u8; 97];
    for _ in 0..64 {
        rng.fill(&mut d[..])?;
        match <EcdhP384 as ic_core::traits::KeyAgreement>::public_key(&d[..], &mut public) {
            Ok(()) => return Ok(d),
            Err(e) if e.kind() == ErrorKind::InvalidParameter => continue,
            Err(e) => return Err(e),
        }
    }
    Err(ic_core::err!(
        EntropyFailure,
        "ic-ratchet: 64 P-384 scalar draws all out of range"
    ))
}

impl SoftwareIdentity {
    /// Length of [`Self::export_secret`]'s output for `suite`: the suite byte
    /// and the two private keys (1 + 48 + 48, or 1 + 32 + 32).
    pub const fn secret_len(suite: Suite) -> usize {
        1 + suite.sign_secret_len() + suite.ec_secret_len()
    }

    /// A fresh identity of the default suite, CNSA 2.0, from `rng`.
    pub fn generate(rng: &mut dyn RandomSource) -> Result<Self> {
        Self::generate_suite(Suite::DEFAULT, rng)
    }

    /// A fresh identity of `suite` from `rng`.
    pub fn generate_suite(suite: Suite, rng: &mut dyn RandomSource) -> Result<Self> {
        match suite {
            Suite::X25519 => {
                let mut secret = Zeroizing::new([0u8; 65]);
                secret[0] = suite.code();
                rng.fill(&mut secret[1..])?;
                Self::from_secret(&secret[..])
            }
            Suite::Cnsa2 => {
                let ecdsa = random_p384_scalar(rng)?;
                let ecdh = random_p384_scalar(rng)?;
                Self::cnsa2(ecdsa, ecdh)
            }
        }
    }

    fn cnsa2(ecdsa: Zeroizing<[u8; 48]>, ecdh: Zeroizing<[u8; 48]>) -> Result<Self> {
        let mut sign_pub = [0u8; 97];
        <EcdsaP384Sha384 as SignatureScheme>::public_key(&ecdsa[..], &mut sign_pub)?;
        let mut agree_pub = [0u8; 97];
        <EcdhP384 as ic_core::traits::KeyAgreement>::public_key(&ecdh[..], &mut agree_pub)?;
        Ok(Self {
            keys: Keys::Cnsa2 { ecdsa, ecdh },
            sign_spki: spki_of_p384(&sign_pub)?,
            agree_spki: spki_of_p384(&agree_pub)?,
        })
    }

    /// The identity [`Self::export_secret`] exported: `u8 suite code ||
    /// signing key || agreement key`. For the X25519 suite an Ed25519 seed and
    /// an X25519 secret; for the CNSA suite two P-384 scalars, each refused
    /// with `InvalidParameter` if zero or not below the group order.
    pub fn from_secret(secret: &[u8]) -> Result<Self> {
        ensure!(
            !secret.is_empty(),
            InvalidLength,
            "ic-ratchet: identity secret"
        );
        let suite = Suite::from_code(secret[0])?;
        ensure!(
            secret.len() == Self::secret_len(suite),
            InvalidLength,
            "ic-ratchet: identity secret length"
        );
        match suite {
            Suite::X25519 => {
                let mut ed_seed = key32();
                ed_seed.copy_from_slice(&secret[1..33]);
                let mut x_secret = key32();
                x_secret.copy_from_slice(&secret[33..65]);
                let mut ed_pub = [0u8; 32];
                Ed25519::public_key(&ed_seed[..], &mut ed_pub)?;
                let mut x_pub = [0u8; 32];
                <X25519 as ic_core::traits::KeyAgreement>::public_key(&x_secret[..], &mut x_pub)?;
                Ok(Self {
                    keys: Keys::X25519 { ed_seed, x_secret },
                    sign_spki: spki_25519(&ED25519_SPKI_PREFIX, &ed_pub),
                    agree_spki: spki_25519(&X25519_SPKI_PREFIX, &x_pub),
                })
            }
            Suite::Cnsa2 => {
                let mut ecdsa = Zeroizing::new([0u8; 48]);
                ecdsa.copy_from_slice(&secret[1..49]);
                let mut ecdh = Zeroizing::new([0u8; 48]);
                ecdh.copy_from_slice(&secret[49..97]);
                Self::cnsa2(ecdsa, ecdh)
            }
        }
    }

    /// The identity's suite.
    pub fn suite(&self) -> Suite {
        match self.keys {
            Keys::X25519 { .. } => Suite::X25519,
            Keys::Cnsa2 { .. } => Suite::Cnsa2,
        }
    }

    /// The private keys, for provisioning a new device only. Erased on drop.
    pub fn export_secret(&self) -> SecretBytes {
        let mut out = Vec::with_capacity(Self::secret_len(self.suite()));
        out.push(self.suite().code());
        match &self.keys {
            Keys::X25519 { ed_seed, x_secret } => {
                out.extend_from_slice(&ed_seed[..]);
                out.extend_from_slice(&x_secret[..]);
            }
            Keys::Cnsa2 { ecdsa, ecdh } => {
                out.extend_from_slice(&ecdsa[..]);
                out.extend_from_slice(&ecdh[..]);
            }
        }
        SecretBytes::new(out)
    }

    /// An [`Identity`] over these keys.
    pub fn identity(&self, rng: &mut dyn RandomSource) -> Result<Identity<'_>> {
        Identity::new(self, self, rng)
    }
}

impl Signer for SoftwareIdentity {
    fn algorithms(&self) -> &[SignatureAlgorithm] {
        match self.keys {
            Keys::X25519 { .. } => &[SignatureAlgorithm::Ed25519],
            Keys::Cnsa2 { .. } => &[SignatureAlgorithm::EcdsaP384Sha384],
        }
    }

    fn public_key(&self) -> &[u8] {
        &self.sign_spki
    }

    fn custody(&self) -> Custody {
        Custody::Software
    }

    /// Ed25519's 64 bytes, or ECDSA P-384 as a DER `Ecdsa-Sig-Value`, as
    /// every `Signer` returns ECDSA.
    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
        _rng: &mut dyn RandomSource,
        out: &mut [u8],
    ) -> Result<usize> {
        ensure!(
            algorithm == self.suite().signature_algorithm(),
            InvalidParameter,
            "ic-ratchet: software identity signs only with its suite's algorithm"
        );
        match &self.keys {
            Keys::X25519 { ed_seed, .. } => {
                ensure!(
                    out.len() >= 64,
                    InvalidLength,
                    "ic-ratchet: signature buffer"
                );
                Ed25519::sign(&ed_seed[..], message, &mut out[..64])?;
                Ok(64)
            }
            Keys::Cnsa2 { ecdsa, .. } => {
                ensure!(
                    out.len() >= ECDSA_P384_DER_MAX,
                    InvalidLength,
                    "ic-ratchet: signature buffer"
                );
                let mut fixed = [0u8; 96];
                <EcdsaP384Sha384 as SignatureScheme>::sign(&ecdsa[..], message, &mut fixed)?;
                ic_pkix::ecdsa_signature::to_der(&fixed, out)
            }
        }
    }
}

impl KeyAgreement for SoftwareIdentity {
    fn algorithm(&self) -> AgreementAlgorithm {
        self.suite().agreement_algorithm()
    }

    fn public_key(&self) -> &[u8] {
        &self.agree_spki
    }

    fn custody(&self) -> Custody {
        Custody::Software
    }

    fn agree(&self, peer_public: &[u8], out: &mut [u8]) -> Result<usize> {
        let suite = self.suite();
        let len = suite.dh_len();
        ensure!(
            out.len() >= len,
            InvalidLength,
            "ic-ratchet: shared secret buffer"
        );
        ensure!(
            peer_public.len() == suite.ec_public_len(),
            InvalidParameter,
            "ic-ratchet: peer agreement key length"
        );
        // ic_ec::X25519 refuses an all-zero output (RFC 7748 section 6.1);
        // ic_ec::EcdhP384 validates the peer point (SP 800-56A). Errors pass
        // through unchanged, so a module in its error state reports that
        // rather than a bad key.
        match &self.keys {
            Keys::X25519 { x_secret, .. } => <X25519 as ic_core::traits::KeyAgreement>::agree(
                &x_secret[..],
                peer_public,
                &mut out[..32],
            )?,
            Keys::Cnsa2 { ecdh, .. } => <EcdhP384 as ic_core::traits::KeyAgreement>::agree(
                &ecdh[..],
                peer_public,
                &mut out[..48],
            )?,
        }
        Ok(len)
    }
}

/// Agreement between a software ratchet, ephemeral or prekey secret and a
/// peer key: X25519, or ECDH P-384 (which validates the peer point).
pub(crate) fn dh(suite: Suite, secret: &[u8], peer: &[u8]) -> Result<SecretBytes> {
    ensure!(
        secret.len() == suite.ec_secret_len(),
        Internal,
        "ic-ratchet: agreement secret length"
    );
    ensure!(
        peer.len() == suite.ec_public_len(),
        InvalidParameter,
        "ic-ratchet: peer agreement key length"
    );
    let mut out = SecretBytes::new(alloc::vec![0u8; suite.dh_len()]);
    match suite {
        Suite::X25519 => <X25519 as ic_core::traits::KeyAgreement>::agree(
            secret,
            peer,
            out.as_mut_slice_crate(),
        )?,
        Suite::Cnsa2 => <EcdhP384 as ic_core::traits::KeyAgreement>::agree(
            secret,
            peer,
            out.as_mut_slice_crate(),
        )?,
    }
    Ok(out)
}

/// A fresh agreement key pair of `suite`: (secret, public).
pub(crate) fn generate_dh(
    suite: Suite,
    rng: &mut dyn RandomSource,
) -> Result<(SecretBytes, Vec<u8>)> {
    match suite {
        Suite::X25519 => {
            let mut secret = key32();
            rng.fill(&mut secret[..])?;
            let mut public = [0u8; 32];
            <X25519 as ic_core::traits::KeyAgreement>::public_key(&secret[..], &mut public)?;
            Ok((SecretBytes::from_slice(&secret[..]), public.to_vec()))
        }
        Suite::Cnsa2 => {
            let d = random_p384_scalar(rng)?;
            let mut public = [0u8; 97];
            <EcdhP384 as ic_core::traits::KeyAgreement>::public_key(&d[..], &mut public)?;
            Ok((SecretBytes::from_slice(&d[..]), public.to_vec()))
        }
    }
}

/// Check that an identity is of `suite`.
pub(crate) fn require_suite(suite: Suite, id: &IdentityPublic) -> Result<()> {
    same_suite(suite, id.suite())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The P-384 SPKI this module builds is what `ic-pkix` reads back, and
    /// the identity built on it verifies its own binding.
    #[test]
    fn cnsa_identities_build_and_round_trip() {
        let mut rng = ic_drbg::Rng::from_os().unwrap();
        let k = SoftwareIdentity::generate(&mut rng).unwrap();
        assert_eq!(k.suite(), Suite::Cnsa2);
        let id = k.identity(&mut rng).unwrap();
        let p = id.public();
        assert_eq!(p.suite(), Suite::Cnsa2);
        assert_eq!(p.signing_key().len(), 97);
        assert_eq!(p.agreement_key().len(), 97);
        let bytes = p.to_bytes();
        assert_eq!(bytes.len(), IdentityPublic::encoded_len(Suite::Cnsa2));
        assert_eq!(bytes[0], Suite::Cnsa2.code());
        let back = IdentityPublic::from_bytes(&bytes).unwrap();
        assert!(back.same_keys(p));
        // Low-s and RFC 6979: the binding is the same bytes every time.
        assert_eq!(&back, k.identity(&mut rng).unwrap().public());
        // Export and import.
        let again = SoftwareIdentity::from_secret(&k.export_secret()).unwrap();
        assert!(again.identity(&mut rng).unwrap().public().same_keys(p));
        // The suite byte is checked and bound: the other code fails.
        let mut t = bytes.clone();
        t[0] = Suite::X25519.code();
        assert!(IdentityPublic::from_bytes(&t).is_err());
    }

    /// A signer of the wrong algorithm for the agreer's suite is refused.
    #[test]
    fn mixed_suite_key_holders_are_refused() {
        let mut rng = ic_drbg::Rng::from_os().unwrap();
        let c = SoftwareIdentity::generate_suite(Suite::Cnsa2, &mut rng).unwrap();
        let x = SoftwareIdentity::generate_suite(Suite::X25519, &mut rng).unwrap();
        assert!(Identity::new(&c, &x, &mut rng).is_err());
        assert!(Identity::new(&x, &c, &mut rng).is_err());
        assert!(Identity::new(&c, &c, &mut rng).is_ok());
        assert!(Identity::new(&x, &x, &mut rng).is_ok());
    }

    /// Scalars of zero or past the order are refused on import.
    #[test]
    fn out_of_range_scalars_are_refused() {
        let mut s = [0u8; 97];
        s[0] = Suite::Cnsa2.code();
        s[1..].fill(0xff);
        assert!(SoftwareIdentity::from_secret(&s).is_err());
        s[1..].fill(0);
        assert!(SoftwareIdentity::from_secret(&s).is_err());
        assert!(SoftwareIdentity::from_secret(&s[..96]).is_err());
        assert!(SoftwareIdentity::from_secret(&[]).is_err());
    }

    /// An application signature verifies under its own label and message
    /// only: not under another label, not with bytes moved across the
    /// boundary between label and message, not by another identity, and not
    /// once altered. In both suites.
    #[test]
    fn labelled_signatures_bind_their_label_and_message() {
        let mut rng = ic_drbg::Rng::from_os().unwrap();
        for suite in [Suite::Cnsa2, Suite::X25519] {
            let k = SoftwareIdentity::generate_suite(suite, &mut rng).unwrap();
            let other = SoftwareIdentity::generate_suite(suite, &mut rng).unwrap();
            let id = k.identity(&mut rng).unwrap();
            let p = id.public();
            let sig = id.sign_labelled(b"card v6", b"handle", &mut rng).unwrap();
            assert_eq!(sig.len(), suite.signature_len());
            p.verify_labelled(b"card v6", b"handle", &sig).unwrap();

            let refused = |label: &[u8], msg: &[u8], sig: &[u8]| {
                let e = p.verify_labelled(label, msg, sig).unwrap_err();
                assert_eq!(e.kind(), ErrorKind::AuthenticationFailed, "{suite:?}");
            };
            refused(b"card v7", b"handle", &sig);
            refused(b"card v6", b"handlf", &sig);
            // The same concatenation, split differently.
            let split = id.sign_labelled(b"ab", b"c", &mut rng).unwrap();
            p.verify_labelled(b"ab", b"c", &split).unwrap();
            refused(b"a", b"bc", &split);
            refused(b"abc", b"", &split);
            // Altered, in its first and last bytes.
            for i in [0, sig.len() - 1] {
                let mut t = sig.clone();
                t[i] ^= 1;
                refused(b"card v6", b"handle", &t);
            }
            // Another identity's key.
            let o = other.identity(&mut rng).unwrap();
            let e = o
                .public()
                .verify_labelled(b"card v6", b"handle", &sig)
                .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::AuthenticationFailed);
            // Malformed as well as wrong: an `R` that is no point (y = 2^255 - 1,
            // above p) and an unreduced `S` are the same refusal.
            let mut t = sig.clone();
            if suite == Suite::X25519 {
                t[..32].fill(0xff);
                t[31] = 0x7f;
                refused(b"card v6", b"handle", &t);
                let mut t = sig.clone();
                t[32..].fill(0xff);
                refused(b"card v6", b"handle", &t);
            } else {
                t[..48].fill(0);
                refused(b"card v6", b"handle", &t);
            }
            // Not an identity binding over the same bytes either.
            assert!(verify_signature(suite, p.signing_key(), b"handle", &sig).is_err());

            // Labels of 1 and 255 bytes are accepted; 0 and 256 are not.
            let long = [b'x'; MAX_SIGNATURE_LABEL];
            let s255 = id.sign_labelled(&long, b"m", &mut rng).unwrap();
            p.verify_labelled(&long, b"m", &s255).unwrap();
            id.sign_labelled(b"x", b"m", &mut rng).unwrap();
            for bad in [&[][..], &[b'x'; MAX_SIGNATURE_LABEL + 1][..]] {
                let e = id.sign_labelled(bad, b"m", &mut rng).unwrap_err();
                assert_eq!(e.kind(), ErrorKind::InvalidParameter);
                let e = p.verify_labelled(bad, b"m", &s255).unwrap_err();
                assert_eq!(e.kind(), ErrorKind::InvalidParameter);
            }
        }
    }

    /// A valid ECDSA P-384 signature turned to high `s` (`n - s`) is refused,
    /// though plain ECDSA accepts it: one encoding per signature.
    #[test]
    fn high_s_labelled_signatures_are_refused() {
        // The order of P-384, SP 800-186 section 3.2.1.4. Were it wrong,
        // `n - s` would fail plain verification below, not only the rule.
        const N: [u8; 48] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81,
            0xf4, 0x37, 0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec,
            0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
        ];
        let mut rng = ic_drbg::Rng::from_os().unwrap();
        let k = SoftwareIdentity::generate_suite(Suite::Cnsa2, &mut rng).unwrap();
        let id = k.identity(&mut rng).unwrap();
        let p = id.public();
        let sig = id.sign_labelled(b"card v6", b"handle", &mut rng).unwrap();
        assert!(EcdsaP384Sha384::has_low_s(&sig).unwrap());
        let mut high = sig.clone();
        let mut borrow = 0i16;
        for i in (0..48).rev() {
            let d = i16::from(N[i]) - i16::from(sig[48 + i]) - borrow;
            borrow = i16::from(d < 0);
            high[48 + i] = (d + 256 * borrow) as u8;
        }
        assert_eq!(borrow, 0);
        assert!(!EcdsaP384Sha384::has_low_s(&high).unwrap());
        let m = labelled_message(Suite::Cnsa2, b"card v6", b"handle").unwrap();
        <EcdsaP384Sha384 as SignatureScheme>::verify(p.signing_key(), &m, &high).unwrap();
        let e = p.verify_labelled(b"card v6", b"handle", &high).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::AuthenticationFailed);
    }

    /// What is signed, byte for byte, so a stored signature keeps verifying.
    #[test]
    fn the_labelled_message_layout_is_fixed() {
        for suite in [Suite::Cnsa2, Suite::X25519] {
            let id = suite.id().as_bytes();
            let mut want = b"IronCrypto-ic-ratchet-v1 application signature".to_vec();
            want.push(id.len() as u8);
            want.extend_from_slice(id);
            want.extend_from_slice(&[2, b'L', b'1']);
            want.extend_from_slice(b"msg");
            assert_eq!(labelled_message(suite, b"L1", b"msg").unwrap(), want);
        }
    }

    /// The application prefix and every string ic-ratchet signs for itself
    /// are prefix-free in both directions, so no application message can be
    /// read as one of ic-ratchet's own, whatever the label and message.
    #[test]
    fn the_application_prefix_collides_with_no_internal_signature() {
        for suite in [Suite::Cnsa2, Suite::X25519] {
            let l = suite.labels();
            // Every label the suite has, signed or not, so one added later
            // for a signature is covered if it is added to `Labels`.
            let crate::kdf::Labels {
                pqxdh_info,
                split,
                dr_root,
                spqr,
                braid,
                tr,
                message,
                header,
                ad,
                transcript,
                base,
                binding,
                prekey_signed,
                prekey_one_time,
                prekey_kem,
                mailbox,
                sealed,
                state_session,
                state_prekeys,
            } = *l;
            for internal in [
                pqxdh_info,
                split,
                dr_root,
                spqr,
                braid,
                tr,
                message,
                header,
                ad,
                transcript,
                base,
                binding,
                prekey_signed,
                prekey_one_time,
                prekey_kem,
                mailbox,
                sealed,
                state_session,
                state_prekeys,
                crate::set::LABEL,
            ] {
                assert!(
                    !internal.starts_with(APPLICATION_PREFIX)
                        && !APPLICATION_PREFIX.starts_with(internal),
                    "{suite:?}: {:?}",
                    core::str::from_utf8(internal)
                );
            }
        }
    }
}
