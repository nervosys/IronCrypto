//! Identities: an Ed25519 key that signs and an X25519 key that agrees, bound
//! together by a signature, with the private halves held wherever an
//! `ic_core::sig::Signer` and a [`KeyAgreement`] keep them.
//!
//! This is the deviation from Signal's PQXDH: there one X25519 key does both
//! jobs, signing through XEdDSA. Here the two jobs have two keys, and
//! [`IdentityPublic`] carries the Ed25519 key's signature over the X25519 key
//! so that nobody can pair one person's signing key with another's agreement
//! key.

use crate::agreement::{AgreementAlgorithm, KeyAgreement};
use crate::wire::{key32, Key32, Reader, Writer};
use alloc::vec::Vec;
use ic_core::sig::{Custody, SignatureAlgorithm, Signer};
use ic_core::traits::{KeyAgreement as _, RandomSource, SignatureScheme};
use ic_core::{ensure, Result, Zeroizing};
use ic_ec::{Ed25519, Ed25519VerifyKey, X25519};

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
/// `EncodeKEM`'s type byte for an ML-KEM-1024 key.
pub(crate) const TYPE_MLKEM1024: u8 = 0x23;

const BINDING_LABEL: &[u8] = b"IronCrypto-ic-ratchet-v1 identity binding";

/// The raw key inside a 44-byte SPKI with the given prefix.
fn spki_key(spki: &[u8], prefix: &[u8; 12]) -> Result<[u8; 32]> {
    ensure!(
        spki.len() == 44 && spki[..12] == prefix[..],
        InvalidParameter,
        "ic-ratchet: identity key is not of the expected algorithm"
    );
    let mut k = [0u8; 32];
    k.copy_from_slice(&spki[12..]);
    Ok(k)
}

fn spki(prefix: &[u8; 12], key: &[u8; 32]) -> [u8; 44] {
    let mut out = [0u8; 44];
    out[..12].copy_from_slice(prefix);
    out[12..].copy_from_slice(key);
    out
}

/// Verify an Ed25519 signature, as an `AuthenticationFailed` refusal.
pub(crate) fn verify_ed25519(
    public: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<()> {
    Ed25519VerifyKey::from_bytes(public)?.verify(message, signature)
}

/// An identity's public half: both keys and the binding signature.
#[derive(Clone, PartialEq, Eq)]
pub struct IdentityPublic {
    ed25519: [u8; 32],
    x25519: [u8; 32],
    binding: [u8; 64],
}

impl core::fmt::Debug for IdentityPublic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "IdentityPublic(ed25519 ")?;
        for b in &self.ed25519[..8] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "..)")
    }
}

impl IdentityPublic {
    /// Encoded length: Ed25519 key, X25519 key, binding signature.
    pub const LEN: usize = 128;

    /// Parse, and verify the binding signature. An identity whose X25519 key
    /// its Ed25519 key did not sign is refused with `AuthenticationFailed`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() == Self::LEN,
            MalformedEncoding,
            "ic-ratchet: identity length"
        );
        let mut r = Reader::new(bytes);
        let id = Self {
            ed25519: r.array()?,
            x25519: r.array()?,
            binding: r.array()?,
        };
        verify_ed25519(
            &id.ed25519,
            &binding_message(&id.ed25519, &id.x25519),
            &id.binding,
        )?;
        Ok(id)
    }

    /// The 128-byte encoding.
    pub fn to_bytes(&self) -> [u8; 128] {
        let mut out = [0u8; 128];
        out[..32].copy_from_slice(&self.ed25519);
        out[32..64].copy_from_slice(&self.x25519);
        out[64..].copy_from_slice(&self.binding);
        out
    }

    /// The Ed25519 key, which signs this identity's prekeys.
    pub fn ed25519(&self) -> &[u8; 32] {
        &self.ed25519
    }

    /// The X25519 key, which takes part in PQXDH's DH1 and DH2.
    pub fn x25519(&self) -> &[u8; 32] {
        &self.x25519
    }

    /// Whether this is the same identity as `other`: both keys equal. The
    /// binding signature is deterministic for a given pair, but is not
    /// compared, so two encodings of one identity are the same identity.
    pub fn same_keys(&self, other: &IdentityPublic) -> bool {
        self.ed25519 == other.ed25519 && self.x25519 == other.x25519
    }

    /// `EncodeEC(IK_ed) || EncodeEC(IK_x)`, the identity's part of AD and the
    /// transcript.
    pub(crate) fn encode_keys(&self, w: &mut Writer) {
        w.u8(TYPE_ED25519)
            .raw(&self.ed25519)
            .u8(TYPE_X25519)
            .raw(&self.x25519);
    }
}

pub(crate) fn binding_message(ed: &[u8; 32], x: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(BINDING_LABEL.len() + 66);
    m.extend_from_slice(BINDING_LABEL);
    m.push(TYPE_ED25519);
    m.extend_from_slice(ed);
    m.push(TYPE_X25519);
    m.extend_from_slice(x);
    m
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
    /// The signer must offer Ed25519 and the agreer X25519; each public key is
    /// read from its `SubjectPublicKeyInfo`. The binding signature is checked
    /// after it is made, so a holder that signs wrongly is caught here rather
    /// than by a peer.
    pub fn new(
        signer: &'k dyn Signer,
        agreer: &'k dyn KeyAgreement,
        rng: &mut dyn RandomSource,
    ) -> Result<Self> {
        ensure!(
            signer.algorithms().contains(&SignatureAlgorithm::Ed25519),
            InvalidParameter,
            "ic-ratchet: the identity signer must offer Ed25519"
        );
        ensure!(
            agreer.algorithm() == AgreementAlgorithm::X25519,
            InvalidParameter,
            "ic-ratchet: the identity agreer must offer X25519"
        );
        let ed25519 = spki_key(signer.public_key(), &ED25519_SPKI_PREFIX)?;
        let x25519 = spki_key(agreer.public_key(), &X25519_SPKI_PREFIX)?;
        let mut binding = [0u8; 64];
        let message = binding_message(&ed25519, &x25519);
        let n = signer.sign(SignatureAlgorithm::Ed25519, &message, rng, &mut binding)?;
        ensure!(n == 64, Internal, "ic-ratchet: Ed25519 signature length");
        verify_ed25519(&ed25519, &message, &binding)?;
        Ok(Self {
            signer,
            agreer,
            public: IdentityPublic {
                ed25519,
                x25519,
                binding,
            },
        })
    }

    /// The public half.
    pub fn public(&self) -> &IdentityPublic {
        &self.public
    }

    /// An Ed25519 signature by the identity key.
    pub(crate) fn sign(&self, message: &[u8], rng: &mut dyn RandomSource) -> Result<[u8; 64]> {
        let mut sig = [0u8; 64];
        let n = self
            .signer
            .sign(SignatureAlgorithm::Ed25519, message, rng, &mut sig)?;
        ensure!(n == 64, Internal, "ic-ratchet: Ed25519 signature length");
        Ok(sig)
    }

    /// X25519 between the identity key and `peer`.
    pub(crate) fn agree(&self, peer: &[u8; 32]) -> Result<Key32> {
        let mut out = key32();
        let n = self.agreer.agree(peer, &mut out[..])?;
        ensure!(n == 32, Internal, "ic-ratchet: X25519 output length");
        // A provider that does not refuse a small-order peer is caught here.
        // Whether the output is all zero is all this reveals.
        ensure!(
            ic_core::ct::eq(&out[..], &[0u8; 32]).unwrap_u8() == 0,
            InvalidParameter,
            "ic-ratchet: all-zero X25519 output"
        );
        Ok(out)
    }
}

/// An identity held in memory: an Ed25519 seed and an X25519 secret.
///
/// For tests, for agents without a key store, and for the identity a new
/// device receives by provisioning. It implements [`Signer`] and [`KeyAgreement`],
/// so an [`Identity`] built on it behaves exactly as one built on IronKeys.
pub struct SoftwareIdentity {
    ed_seed: Key32,
    x_secret: Key32,
    ed_spki: [u8; 44],
    x_spki: [u8; 44],
}

impl core::fmt::Debug for SoftwareIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SoftwareIdentity(..)")
    }
}

impl SoftwareIdentity {
    /// Length of [`Self::export_secret`]'s output.
    pub const SECRET_LEN: usize = 64;

    /// A fresh identity from `rng`.
    pub fn generate(rng: &mut dyn RandomSource) -> Result<Self> {
        let mut secret = Zeroizing::new([0u8; 64]);
        rng.fill(&mut secret[..])?;
        Self::from_secret(&secret)
    }

    /// The identity whose Ed25519 seed is `secret[..32]` and X25519 secret
    /// `secret[32..]`.
    pub fn from_secret(secret: &[u8; 64]) -> Result<Self> {
        let mut ed_seed = key32();
        ed_seed.copy_from_slice(&secret[..32]);
        let mut x_secret = key32();
        x_secret.copy_from_slice(&secret[32..]);
        let mut ed_pub = [0u8; 32];
        Ed25519::public_key(&ed_seed[..], &mut ed_pub)?;
        let mut x_pub = [0u8; 32];
        X25519::public_key(&x_secret[..], &mut x_pub)?;
        Ok(Self {
            ed_seed,
            x_secret,
            ed_spki: spki(&ED25519_SPKI_PREFIX, &ed_pub),
            x_spki: spki(&X25519_SPKI_PREFIX, &x_pub),
        })
    }

    /// The private keys, for provisioning a new device only. Erased on drop.
    pub fn export_secret(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0u8; 64]);
        out[..32].copy_from_slice(&self.ed_seed[..]);
        out[32..].copy_from_slice(&self.x_secret[..]);
        out
    }

    /// An [`Identity`] over these keys.
    pub fn identity(&self, rng: &mut dyn RandomSource) -> Result<Identity<'_>> {
        Identity::new(self, self, rng)
    }
}

impl Signer for SoftwareIdentity {
    fn algorithms(&self) -> &[SignatureAlgorithm] {
        &[SignatureAlgorithm::Ed25519]
    }

    fn public_key(&self) -> &[u8] {
        &self.ed_spki
    }

    fn custody(&self) -> Custody {
        Custody::Software
    }

    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
        _rng: &mut dyn RandomSource,
        out: &mut [u8],
    ) -> Result<usize> {
        ensure!(
            algorithm == SignatureAlgorithm::Ed25519,
            InvalidParameter,
            "ic-ratchet: software identity signs only with Ed25519"
        );
        ensure!(
            out.len() >= 64,
            InvalidLength,
            "ic-ratchet: signature buffer"
        );
        Ed25519::sign(&self.ed_seed[..], message, &mut out[..64])?;
        Ok(64)
    }
}

impl KeyAgreement for SoftwareIdentity {
    fn algorithm(&self) -> AgreementAlgorithm {
        AgreementAlgorithm::X25519
    }

    fn public_key(&self) -> &[u8] {
        &self.x_spki
    }

    fn custody(&self) -> Custody {
        Custody::Software
    }

    fn agree(&self, peer_public: &[u8], out: &mut [u8]) -> Result<usize> {
        ensure!(
            out.len() >= 32,
            InvalidLength,
            "ic-ratchet: shared secret buffer"
        );
        ensure!(
            peer_public.len() == 32,
            InvalidParameter,
            "ic-ratchet: X25519 key length"
        );
        // ic_ec::X25519 refuses an all-zero output (RFC 7748 section 6.1).
        // Errors pass through unchanged, so a module in its error state
        // reports that rather than a bad key.
        X25519::agree(&self.x_secret[..], peer_public, &mut out[..32])?;
        Ok(32)
    }
}

/// X25519 between a software ratchet or ephemeral key and a peer key.
pub(crate) fn dh(secret: &Key32, peer: &[u8; 32]) -> Result<Key32> {
    let mut out = key32();
    X25519::agree(&secret[..], peer, &mut out[..])?;
    Ok(out)
}

/// A fresh X25519 key pair.
pub(crate) fn generate_dh(rng: &mut dyn RandomSource) -> Result<(Key32, [u8; 32])> {
    let mut secret = key32();
    rng.fill(&mut secret[..])?;
    let mut public = [0u8; 32];
    X25519::public_key(&secret[..], &mut public)?;
    Ok((secret, public))
}
