//! Composite ML-KEM with ECDH on a NIST curve, per
//! draft-ietf-lamps-pq-composite-kem-23: the KEMs a CMS `KEMRecipientInfo`
//! (RFC 9629) names to encrypt to a hybrid recipient.
//!
//! Experimental in one sense only: an IETF Internet-Draft, not yet an RFC, so
//! the labels, the OIDs and the encodings are the draft's and change if it
//! does. It is checked against the draft's own test vectors (below).
//!
//! The four composites whose traditional half is ECDH on a NIST prime curve:
//!
//! | algorithm | OID | label |
//! |---|---|---|
//! | `id-MLKEM768-ECDH-P256-SHA3-256` | 1.3.6.1.5.5.7.6.59 | `MLKEM768-P256` |
//! | `id-MLKEM768-ECDH-P384-SHA3-256` | 1.3.6.1.5.5.7.6.60 | `MLKEM768-P384` |
//! | `id-MLKEM1024-ECDH-P384-SHA3-256` | 1.3.6.1.5.5.7.6.63 | `MLKEM1024-P384` |
//! | `id-MLKEM1024-ECDH-P521-SHA3-256` | 1.3.6.1.5.5.7.6.66 | `MLKEM1024-P521` |
//!
//! `id-MLKEM1024-ECDH-P384-SHA3-256` pairs CNSA 2.0's KEM with CNSA 1.0's key
//! agreement; `id-MLKEM768-ECDH-P256-SHA3-256` is the smaller fallback. The
//! draft's RSA, X25519, X448 and Brainpool composites are not here.
//!
//! # The construction
//!
//! Encapsulation runs ML-KEM's own encapsulation and an ephemeral-static ECDH
//! (the draft's DHKEM, section 2.2), and combines them (section 3.4):
//!
//! ```text
//! ss = SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label)
//! ```
//!
//! where `tradSS` is SP 800-56A's `Z`, the x-coordinate of the shared point,
//! `tradCT` the ephemeral public key and `tradPK` the recipient's. ML-KEM's
//! ciphertext and key are not hashed: ML-KEM is ciphertext second-preimage
//! resistant (section 9.2). This is the same combiner as
//! [`crate::mlkem1024_p384`]'s, the same code, called with each composite's
//! label.
//!
//! # Encodings (draft section 4)
//!
//! Each is a concatenation, ML-KEM first, and for these four every part is
//! fixed length, so every total is exact and checked exactly:
//!
//! * public key: the ML-KEM encapsulation key, then the uncompressed point
//!   `04 || X || Y`, with no OCTET STRING around it;
//! * private key: ML-KEM's 64-byte seed `d || z`, then an RFC 5915
//!   `ECPrivateKey` (version 1, the scalar, the curve's OID as
//!   `parameters`, and no `publicKey`), in DER;
//! * ciphertext: the ML-KEM ciphertext, then the ephemeral uncompressed point.
//!
//! The `ECPrivateKey` of a given curve has exactly one DER encoding, so it is
//! read by comparing its framing bytes with that encoding; the framing is not
//! secret. A compressed point, a key carrying `publicKey`, or one naming
//! another curve is refused.
//!
//! # Validation
//!
//! Encapsulation runs FIPS 203 section 7.2's modulus check on the ML-KEM key,
//! and SP 800-56A section 5.6.2.3.3's full public-key validation on the
//! point: coordinates below `p`, on the curve, not the identity (every NIST
//! prime curve has cofactor 1, so there is no subgroup to check).
//! [`validate_public_key`] runs both on their own, for a key read from a
//! certificate. Decapsulation validates the ephemeral point the same way and
//! refuses one that fails; that depends only on public bytes and reveals
//! nothing. A tampered ML-KEM half is not an error: ML-KEM rejects it
//! implicitly, and the secret is pseudorandom.
//!
//! Decapsulation needs `tradPK` (draft section 10.4); it is derived from the
//! private scalar here (section 10.4.2), so a caller passes only the private
//! key. The ML-KEM decapsulation key is rebuilt from the seed, so FIPS 203
//! section 7.3's hash check has nothing to catch.
//!
//! # Under CNSA 2.0
//!
//! The combiner is SHA3-256 and the draft has no SHA-384 variant. CNSA 2.0
//! (NSA advisory PP-26-4956, Table I) lists SHA-3 only for internal hardware
//! use, so a national security system that keys from this combiner relies on
//! a hash outside the suite. The ontology records that as a constraint.
//!
//! # Checked against
//!
//! The draft's Appendix G vectors for all four (the authors' reference
//! implementation's values), in `tests/composite_kem.rs`: each private key
//! derives the vector's public key, and decapsulates the vector's ciphertext
//! to its shared secret. Each self-test does the same with its own vector
//! (`composite_kem/kat.rs`). Encapsulation is randomized, so the vectors
//! cannot fix it; a test rebuilds it from ML-KEM, ECDH and SHA3-256 called
//! directly, in the draft's order.
//!
//! No approval is claimed for the construction. ML-KEM and ECDH on these
//! curves are approved algorithms; the composite is an Internet-Draft.

use crate::mlkem1024_p384::c2pri_combine;
use ic_core::traits::internal::Digest;
use ic_core::traits::{KeyAgreement, RandomSource};
use ic_core::{ensure, err, ErrorKind, Result, Zeroize, Zeroizing};
use ic_mlkem::{MlKem1024, MlKem768};

mod kat;

/// The shared secret's length, for every composite.
pub const SHARED_SECRET_LEN: usize = 32;
/// The ML-KEM seed `d || z` at the front of every private key.
pub const MLKEM_SEED_LEN: usize = 64;
/// The longest public key, [`CompositeKem::MlKem1024EcdhP521`]'s.
pub const MAX_PUBLIC_KEY_LEN: usize = 1701;
/// The longest private key, [`CompositeKem::MlKem1024EcdhP521`]'s.
pub const MAX_PRIVATE_KEY_LEN: usize = 146;
/// The longest ciphertext, [`CompositeKem::MlKem1024EcdhP521`]'s.
pub const MAX_CIPHERTEXT_LEN: usize = 1701;

/// The longest ML-KEM decapsulation key, ML-KEM-1024's.
const MAX_MLKEM_DK: usize = ic_mlkem::kem1024::DECAPS_KEY_LEN;
/// The longest scalar or coordinate, P-521's.
const MAX_SCALAR: usize = 66;
/// The longest uncompressed point, P-521's.
const MAX_POINT: usize = 1 + 2 * MAX_SCALAR;
/// Tries at drawing a scalar in `[1, n - 1]` before giving up. A draw fails
/// with probability below 2^-32 on every curve here.
const SCALAR_TRIES: usize = 16;

/// A composite ML-KEM with ECDH on a NIST curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CompositeKem {
    /// `id-MLKEM768-ECDH-P256-SHA3-256`: ML-KEM-768 and ECDH on P-256.
    MlKem768EcdhP256,
    /// `id-MLKEM768-ECDH-P384-SHA3-256`: ML-KEM-768 and ECDH on P-384.
    MlKem768EcdhP384,
    /// `id-MLKEM1024-ECDH-P384-SHA3-256`: ML-KEM-1024 and ECDH on P-384.
    MlKem1024EcdhP384,
    /// `id-MLKEM1024-ECDH-P521-SHA3-256`: ML-KEM-1024 and ECDH on P-521.
    MlKem1024EcdhP521,
}

/// The ML-KEM parameter set of a composite.
#[derive(Clone, Copy)]
enum Pq {
    MlKem768,
    MlKem1024,
}

/// The curve of a composite.
#[derive(Clone, Copy)]
enum Curve {
    P256,
    P384,
    P521,
}

impl CompositeKem {
    /// Every composite here.
    pub const ALL: [CompositeKem; 4] = [
        Self::MlKem768EcdhP256,
        Self::MlKem768EcdhP384,
        Self::MlKem1024EcdhP384,
        Self::MlKem1024EcdhP521,
    ];

    /// The ontology identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::MlKem768EcdhP256 => "mlkem768-ecdh-p256-sha3-256",
            Self::MlKem768EcdhP384 => "mlkem768-ecdh-p384-sha3-256",
            Self::MlKem1024EcdhP384 => "mlkem1024-ecdh-p384-sha3-256",
            Self::MlKem1024EcdhP521 => "mlkem1024-ecdh-p521-sha3-256",
        }
    }

    /// The draft's name for it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlKem768EcdhP256 => "id-MLKEM768-ECDH-P256-SHA3-256",
            Self::MlKem768EcdhP384 => "id-MLKEM768-ECDH-P384-SHA3-256",
            Self::MlKem1024EcdhP384 => "id-MLKEM1024-ECDH-P384-SHA3-256",
            Self::MlKem1024EcdhP521 => "id-MLKEM1024-ECDH-P521-SHA3-256",
        }
    }

    /// The KEM combiner label, hashed last into every shared secret (draft
    /// section 6).
    pub const fn label(self) -> &'static [u8] {
        match self {
            Self::MlKem768EcdhP256 => b"MLKEM768-P256",
            Self::MlKem768EcdhP384 => b"MLKEM768-P384",
            Self::MlKem1024EcdhP384 => b"MLKEM1024-P384",
            Self::MlKem1024EcdhP521 => b"MLKEM1024-P521",
        }
    }

    /// The object identifier's DER content bytes: 1.3.6.1.5.5.7.6.59, .60,
    /// .63 and .66.
    pub const fn oid(self) -> &'static [u8] {
        match self {
            Self::MlKem768EcdhP256 => &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x3b],
            Self::MlKem768EcdhP384 => &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x3c],
            Self::MlKem1024EcdhP384 => &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x3f],
            Self::MlKem1024EcdhP521 => &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x42],
        }
    }

    /// The composite whose object identifier this is.
    pub fn from_oid(oid: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.oid() == oid)
    }

    const fn pq(self) -> Pq {
        match self {
            Self::MlKem768EcdhP256 | Self::MlKem768EcdhP384 => Pq::MlKem768,
            Self::MlKem1024EcdhP384 | Self::MlKem1024EcdhP521 => Pq::MlKem1024,
        }
    }

    const fn curve(self) -> Curve {
        match self {
            Self::MlKem768EcdhP256 => Curve::P256,
            Self::MlKem768EcdhP384 | Self::MlKem1024EcdhP384 => Curve::P384,
            Self::MlKem1024EcdhP521 => Curve::P521,
        }
    }

    /// The public key's length: 1249, 1281, 1665 or 1701 bytes.
    pub const fn public_key_len(self) -> usize {
        self.pq().ek_len() + self.curve().point_len()
    }

    /// The private key's length: 115, 128, 128 or 146 bytes.
    pub const fn private_key_len(self) -> usize {
        MLKEM_SEED_LEN + self.curve().ec_private_key_len()
    }

    /// The ciphertext's length: 1153, 1185, 1665 or 1701 bytes.
    pub const fn ciphertext_len(self) -> usize {
        self.pq().ct_len() + self.curve().point_len()
    }

    /// The length of the curve's private scalar: 32, 48, 48 or 66 bytes.
    pub const fn scalar_len(self) -> usize {
        self.curve().scalar_len()
    }
}

impl Pq {
    const fn ek_len(self) -> usize {
        match self {
            Pq::MlKem768 => ic_mlkem::kem::ENCAPS_KEY_LEN,
            Pq::MlKem1024 => ic_mlkem::kem1024::ENCAPS_KEY_LEN,
        }
    }

    const fn dk_len(self) -> usize {
        match self {
            Pq::MlKem768 => ic_mlkem::kem::DECAPS_KEY_LEN,
            Pq::MlKem1024 => ic_mlkem::kem1024::DECAPS_KEY_LEN,
        }
    }

    const fn ct_len(self) -> usize {
        match self {
            Pq::MlKem768 => ic_mlkem::kem::CIPHERTEXT_LEN,
            Pq::MlKem1024 => ic_mlkem::kem1024::CIPHERTEXT_LEN,
        }
    }

    /// `ML-KEM.KeyGen_internal(d, z)`.
    fn keygen(self, seed: &[u8; MLKEM_SEED_LEN], ek: &mut [u8], dk: &mut [u8]) -> Result<()> {
        let mut d = Zeroizing::new([0u8; 32]);
        let mut z = Zeroizing::new([0u8; 32]);
        d.copy_from_slice(&seed[..32]);
        z.copy_from_slice(&seed[32..]);
        match self {
            Pq::MlKem768 => MlKem768::keygen_deterministic(&d, &z, fixed_mut(ek)?, fixed_mut(dk)?),
            Pq::MlKem1024 => {
                MlKem1024::keygen_deterministic(&d, &z, fixed_mut(ek)?, fixed_mut(dk)?)
            }
        }
    }

    /// FIPS 203 section 7.2's modulus check.
    fn validate(self, ek: &[u8]) -> Result<()> {
        match self {
            Pq::MlKem768 => MlKem768::validate_encapsulation_key(fixed(ek)?),
            Pq::MlKem1024 => MlKem1024::validate_encapsulation_key(fixed(ek)?),
        }
    }

    /// `ML-KEM.Encaps_internal(ek, m)`, on a key already validated.
    fn encapsulate(self, m: &[u8; 32], ek: &[u8], ct: &mut [u8], ss: &mut [u8; 32]) -> Result<()> {
        match self {
            Pq::MlKem768 => MlKem768::encapsulate_deterministic(m, fixed(ek)?, fixed_mut(ct)?, ss),
            Pq::MlKem1024 => {
                MlKem1024::encapsulate_deterministic(m, fixed(ek)?, fixed_mut(ct)?, ss)
            }
        }
    }

    /// `ML-KEM.Decaps(dk, c)`, implicitly rejecting.
    fn decapsulate(self, dk: &[u8], ct: &[u8], ss: &mut [u8; 32]) -> Result<()> {
        match self {
            Pq::MlKem768 => MlKem768::decapsulate(fixed(dk)?, fixed(ct)?, ss),
            Pq::MlKem1024 => MlKem1024::decapsulate(fixed(dk)?, fixed(ct)?, ss),
        }
    }
}

impl Curve {
    const fn scalar_len(self) -> usize {
        match self {
            Curve::P256 => 32,
            Curve::P384 => 48,
            Curve::P521 => 66,
        }
    }

    const fn point_len(self) -> usize {
        1 + 2 * self.scalar_len()
    }

    /// RFC 5915 `ECPrivateKey` up to the scalar: SEQUENCE, version 1, and the
    /// OCTET STRING's header.
    const fn ec_head(self) -> &'static [u8; 7] {
        match self {
            Curve::P256 => &[0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20],
            Curve::P384 => &[0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30],
            Curve::P521 => &[0x30, 0x50, 0x02, 0x01, 0x01, 0x04, 0x42],
        }
    }

    /// RFC 5915 `ECPrivateKey` after the scalar: `parameters [0]` naming the
    /// curve, prime256v1 (1.2.840.10045.3.1.7), secp384r1 (1.3.132.0.34) or
    /// secp521r1 (1.3.132.0.35), and no `publicKey`.
    const fn ec_tail(self) -> &'static [u8] {
        match self {
            Curve::P256 => &[
                0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            ],
            Curve::P384 => &[0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22],
            Curve::P521 => &[0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23],
        }
    }

    const fn ec_private_key_len(self) -> usize {
        self.ec_head().len() + self.scalar_len() + self.ec_tail().len()
    }

    /// `d * G`, uncompressed. Refuses a scalar of zero or at least `n`.
    fn public_key(self, d: &[u8], out: &mut [u8]) -> Result<()> {
        match self {
            Curve::P256 => <ic_ec::EcdhP256 as KeyAgreement>::public_key(d, out),
            Curve::P384 => <ic_ec::EcdhP384 as KeyAgreement>::public_key(d, out),
            Curve::P521 => <ic_ec::p521::EcdhP521 as KeyAgreement>::public_key(d, out),
        }
    }

    /// SP 800-56A `Z`: the x-coordinate of `d * Q`, after full validation
    /// of `Q`.
    ///
    /// `q` is always the uncompressed length here, at which `ic_ec`'s
    /// decoder accepts only the `04` form: a compressed point cannot pass.
    fn agree(self, d: &[u8], q: &[u8], out: &mut [u8]) -> Result<()> {
        match self {
            Curve::P256 => <ic_ec::EcdhP256 as KeyAgreement>::agree(d, q, out),
            Curve::P384 => <ic_ec::EcdhP384 as KeyAgreement>::agree(d, q, out),
            Curve::P521 => <ic_ec::p521::EcdhP521 as KeyAgreement>::agree(d, q, out),
        }
    }

    /// Full public-key validation of `q` on its own.
    /// Its length is checked by the caller, as for [`Curve::agree`].
    fn validate(self, q: &[u8]) -> Result<()> {
        match self {
            Curve::P256 => ic_ec::p256::PreparedPublicKey::new(q).map(|_| ()),
            Curve::P384 => ic_ec::p384::PreparedPublicKey::new(q).map(|_| ()),
            Curve::P521 => ic_ec::p521::PreparedPublicKey::new(q).map(|_| ()),
        }
    }

    /// Draw a scalar in `[1, n - 1]` from `rng` into `d` and write `d * G` to
    /// `point`: FIPS 186-5 A.2.2's rejection sampling. P-521's first byte is
    /// masked to its one significant bit first.
    fn generate(self, rng: &mut dyn RandomSource, d: &mut [u8], point: &mut [u8]) -> Result<()> {
        for _ in 0..SCALAR_TRIES {
            rng.fill(d)?;
            if let Curve::P521 = self {
                d[0] &= 0x01;
            }
            match self.public_key(d, point) {
                Ok(()) => return Ok(()),
                // Zero, or at least `n`: draw again. Only the rejected value is
                // revealed.
                Err(e) if e.kind() == ErrorKind::InvalidParameter => continue,
                Err(e) => {
                    d.zeroize();
                    return Err(e);
                }
            }
        }
        d.zeroize();
        Err(err!(
            Internal,
            "random source keeps producing out-of-range scalars"
        ))
    }
}

fn fixed<const N: usize>(s: &[u8]) -> Result<&[u8; N]> {
    s.try_into()
        .map_err(|_| err!(Internal, "composite kem component length"))
}

fn fixed_mut<const N: usize>(s: &mut [u8]) -> Result<&mut [u8; N]> {
    s.try_into()
        .map_err(|_| err!(Internal, "composite kem component length"))
}

/// The ML-KEM seed and the EC scalar of a composite private key, after
/// checking its length and its `ECPrivateKey` framing.
fn split_private_key(alg: CompositeKem, sk: &[u8]) -> Result<(&[u8; MLKEM_SEED_LEN], &[u8])> {
    ensure!(
        sk.len() == alg.private_key_len(),
        InvalidLength,
        "composite kem private key"
    );
    let curve = alg.curve();
    let (seed, ec) = sk.split_at(MLKEM_SEED_LEN);
    let (head, rest) = ec.split_at(curve.ec_head().len());
    let (scalar, tail) = rest.split_at(curve.scalar_len());
    // Framing only: these bytes are the same in every key of the curve.
    ensure!(
        head == curve.ec_head() && tail == curve.ec_tail(),
        MalformedEncoding,
        "composite kem private key is not the curve's ECPrivateKey without its public key"
    );
    Ok((fixed(seed)?, scalar))
}

/// From a private key: the composite public key into `pk`, and ML-KEM's
/// expanded decapsulation key into `dk` if one is given. Returns the scalar.
fn expand<'a>(
    alg: CompositeKem,
    sk: &'a [u8],
    pk: &mut [u8],
    dk: Option<&mut [u8]>,
) -> Result<&'a [u8]> {
    ensure!(
        pk.len() == alg.public_key_len(),
        InvalidLength,
        "composite kem public key buffer"
    );
    let (seed, scalar) = split_private_key(alg, sk)?;
    let pq = alg.pq();
    let (ek_pq, ek_t) = pk.split_at_mut(pq.ek_len());
    let mut scratch = Zeroizing::new([0u8; MAX_MLKEM_DK]);
    let dk = match dk {
        Some(dk) => dk,
        None => &mut scratch[..pq.dk_len()],
    };
    pq.keygen(seed, ek_pq, dk)?;
    alg.curve().public_key(scalar, ek_t).map_err(|_| {
        err!(
            InvalidParameter,
            "composite kem private scalar out of range"
        )
    })?;
    Ok(scalar)
}

/// Encode a composite private key from its parts: ML-KEM's 64-byte seed
/// `d || z` and the curve's big-endian private scalar, which is wrapped in
/// the RFC 5915 `ECPrivateKey` the draft requires. `out` must be exactly
/// [`CompositeKem::private_key_len`].
///
/// A scalar of the wrong length is `InvalidLength`; one of zero or at least
/// the group order is `InvalidParameter`. The draft forbids using either part
/// in any other key, composite or not; that is the caller's to keep.
pub fn private_key_from_parts(
    alg: CompositeKem,
    mlkem_seed: &[u8; MLKEM_SEED_LEN],
    scalar: &[u8],
    out: &mut [u8],
) -> Result<()> {
    ic_core::module::operational()?;
    let curve = alg.curve();
    ensure!(
        out.len() == alg.private_key_len(),
        InvalidLength,
        "composite kem private key buffer"
    );
    ensure!(
        scalar.len() == curve.scalar_len(),
        InvalidLength,
        "composite kem private scalar"
    );
    let mut point = [0u8; MAX_POINT];
    curve
        .public_key(scalar, &mut point[..curve.point_len()])
        .map_err(|_| {
            err!(
                InvalidParameter,
                "composite kem private scalar out of range"
            )
        })?;
    let (seed, ec) = out.split_at_mut(MLKEM_SEED_LEN);
    seed.copy_from_slice(mlkem_seed);
    let (head, rest) = ec.split_at_mut(curve.ec_head().len());
    let (d, tail) = rest.split_at_mut(curve.scalar_len());
    head.copy_from_slice(curve.ec_head());
    d.copy_from_slice(scalar);
    tail.copy_from_slice(curve.ec_tail());
    Ok(())
}

/// `KeyGen()` (draft section 3.1): a fresh composite key pair, both
/// components drawn from `rng`. `private_key` and `public_key` must be
/// exactly their lengths. On an error neither holds a key.
pub fn generate(
    alg: CompositeKem,
    rng: &mut dyn RandomSource,
    private_key: &mut [u8],
    public_key: &mut [u8],
) -> Result<()> {
    ic_core::module::operational()?;
    ensure!(
        private_key.len() == alg.private_key_len() && public_key.len() == alg.public_key_len(),
        InvalidLength,
        "composite kem key buffers"
    );
    let curve = alg.curve();
    let mut seed = Zeroizing::new([0u8; MLKEM_SEED_LEN]);
    let mut d = Zeroizing::new([0u8; MAX_SCALAR]);
    let d = &mut d[..curve.scalar_len()];
    let mut point = [0u8; MAX_POINT];
    let made = rng
        .fill(&mut seed[..])
        .and_then(|()| curve.generate(rng, d, &mut point[..curve.point_len()]))
        .and_then(|()| private_key_from_parts(alg, &seed, d, private_key))
        .and_then(|()| expand(alg, private_key, public_key, None).map(|_| ()));
    if made.is_err() {
        private_key.zeroize();
        public_key.zeroize();
    }
    made
}

/// The composite public key of `private_key`, into `out`, which must be
/// exactly [`CompositeKem::public_key_len`].
pub fn public_key(alg: CompositeKem, private_key: &[u8], out: &mut [u8]) -> Result<()> {
    ic_core::module::operational()?;
    expand(alg, private_key, out, None).map(|_| ())
}

/// Check a composite public key without encapsulating to it: its length,
/// FIPS 203 section 7.2's modulus check on the ML-KEM key, and SP 800-56A
/// section 5.6.2.3.3's full validation of the uncompressed point.
/// [`encapsulate`] does the same; this is for a key read from a certificate,
/// before it is relied on.
pub fn validate_public_key(alg: CompositeKem, public_key: &[u8]) -> Result<()> {
    ic_core::module::operational()?;
    ensure!(
        public_key.len() == alg.public_key_len(),
        InvalidLength,
        "composite kem public key"
    );
    let (ek_pq, ek_t) = public_key.split_at(alg.pq().ek_len());
    alg.pq().validate(ek_pq)?;
    alg.curve().validate(ek_t)
}

/// Encapsulation from a scalar whose point `ct_t` is already computed.
fn encapsulate_with(
    alg: CompositeKem,
    public_key: &[u8],
    m: &[u8; 32],
    sk_e: &[u8],
    ct_t: &[u8],
    ciphertext: &mut [u8],
    shared: &mut [u8; SHARED_SECRET_LEN],
) -> Result<()> {
    let (pq, curve) = (alg.pq(), alg.curve());
    let (ek_pq, ek_t) = public_key.split_at(pq.ek_len());
    pq.validate(ek_pq)?;
    let mut ss_t = Zeroizing::new([0u8; MAX_SCALAR]);
    let ss_t = &mut ss_t[..curve.scalar_len()];
    curve.agree(sk_e, ek_t, ss_t)?;
    let (ct_pq, ct_t_out) = ciphertext.split_at_mut(pq.ct_len());
    let mut ss_pq = Zeroizing::new([0u8; 32]);
    pq.encapsulate(m, ek_pq, ct_pq, &mut ss_pq)?;
    ct_t_out.copy_from_slice(ct_t);
    c2pri_combine(&ss_pq, ss_t, ct_t, ek_t, alg.label(), shared);
    Ok(())
}

/// Check the lengths encapsulation needs.
fn encapsulation_lengths(alg: CompositeKem, public_key: &[u8], ciphertext: &[u8]) -> Result<()> {
    ensure!(
        public_key.len() == alg.public_key_len(),
        InvalidLength,
        "composite kem public key"
    );
    ensure!(
        ciphertext.len() == alg.ciphertext_len(),
        InvalidLength,
        "composite kem ciphertext buffer"
    );
    Ok(())
}

/// `Encaps(pk)` (draft section 3.2): a fresh ciphertext to `public_key`, into
/// `ciphertext` (exactly [`CompositeKem::ciphertext_len`]), and its shared
/// secret. ML-KEM's message and the ephemeral scalar come from `rng`.
///
/// Refuses a public key that fails [`validate_public_key`]'s checks. On an
/// error nothing is left in `ciphertext` or `shared`.
pub fn encapsulate(
    alg: CompositeKem,
    rng: &mut dyn RandomSource,
    public_key: &[u8],
    ciphertext: &mut [u8],
    shared: &mut [u8; SHARED_SECRET_LEN],
) -> Result<()> {
    ic_core::module::operational()?;
    let curve = alg.curve();
    let mut m = Zeroizing::new([0u8; 32]);
    let mut sk_e = Zeroizing::new([0u8; MAX_SCALAR]);
    let sk_e = &mut sk_e[..curve.scalar_len()];
    let mut ct_t = [0u8; MAX_POINT];
    let ct_t = &mut ct_t[..curve.point_len()];
    let done = encapsulation_lengths(alg, public_key, ciphertext)
        .and_then(|()| rng.fill(&mut m[..]))
        .and_then(|()| curve.generate(rng, sk_e, ct_t))
        .and_then(|()| encapsulate_with(alg, public_key, &m, sk_e, ct_t, ciphertext, shared));
    if done.is_err() {
        ciphertext.zeroize();
        shared.zeroize();
    }
    done
}

/// [`encapsulate`] with its randomness given: `m`, ML-KEM's 32-byte message,
/// and `ephemeral_scalar`, the curve's big-endian private scalar in
/// `[1, n - 1]`.
///
/// For known-answer tests. Each `(m, ephemeral_scalar)` must be fresh and
/// secret: reusing one under another key or message reuses the ephemeral key
/// pair, which the draft's DHKEM forbids. Production code calls
/// [`encapsulate`].
pub fn encapsulate_derand(
    alg: CompositeKem,
    public_key: &[u8],
    m: &[u8; 32],
    ephemeral_scalar: &[u8],
    ciphertext: &mut [u8],
    shared: &mut [u8; SHARED_SECRET_LEN],
) -> Result<()> {
    ic_core::module::operational()?;
    let curve = alg.curve();
    let mut ct_t = [0u8; MAX_POINT];
    let ct_t = &mut ct_t[..curve.point_len()];
    let done = encapsulation_lengths(alg, public_key, ciphertext)
        .and_then(|()| {
            if ephemeral_scalar.len() == curve.scalar_len() {
                Ok(())
            } else {
                Err(err!(InvalidLength, "composite kem ephemeral scalar"))
            }
        })
        .and_then(|()| curve.public_key(ephemeral_scalar, ct_t))
        .and_then(|()| {
            encapsulate_with(
                alg,
                public_key,
                m,
                ephemeral_scalar,
                ct_t,
                ciphertext,
                shared,
            )
        });
    if done.is_err() {
        ciphertext.zeroize();
        shared.zeroize();
    }
    done
}

/// `Decaps(sk, ct)` (draft section 3.3): the shared secret of `ciphertext`
/// under `private_key`.
///
/// A ciphertext whose ML-KEM half was tampered with gives a pseudorandom
/// secret, not an error, by ML-KEM's implicit rejection. An ECDH half that is
/// not an uncompressed point on the curve is an error, which depends only on
/// public bytes. A private key of the wrong length or framing, or with a
/// scalar out of range, is an error. On an error `shared` is zeroed.
pub fn decapsulate(
    alg: CompositeKem,
    private_key: &[u8],
    ciphertext: &[u8],
    shared: &mut [u8; SHARED_SECRET_LEN],
) -> Result<()> {
    ic_core::module::operational()?;
    let done = decapsulate_inner(alg, private_key, ciphertext, shared);
    if done.is_err() {
        shared.zeroize();
    }
    done
}

fn decapsulate_inner(
    alg: CompositeKem,
    private_key: &[u8],
    ciphertext: &[u8],
    shared: &mut [u8; SHARED_SECRET_LEN],
) -> Result<()> {
    ensure!(
        ciphertext.len() == alg.ciphertext_len(),
        InvalidLength,
        "composite kem ciphertext"
    );
    let (pq, curve) = (alg.pq(), alg.curve());
    let mut pk = [0u8; MAX_PUBLIC_KEY_LEN];
    let pk = &mut pk[..alg.public_key_len()];
    let mut dk = Zeroizing::new([0u8; MAX_MLKEM_DK]);
    let dk = &mut dk[..pq.dk_len()];
    let scalar = expand(alg, private_key, pk, Some(dk))?;
    let ek_t = &pk[pq.ek_len()..];
    let (ct_pq, ct_t) = ciphertext.split_at(pq.ct_len());

    let mut ss_pq = Zeroizing::new([0u8; 32]);
    pq.decapsulate(dk, ct_pq, &mut ss_pq)?;
    let mut ss_t = Zeroizing::new([0u8; MAX_SCALAR]);
    let ss_t = &mut ss_t[..curve.scalar_len()];
    curve.agree(scalar, ct_t, ss_t)?;
    c2pri_combine(&ss_pq, ss_t, ct_t, ek_t, alg.label(), shared);
    Ok(())
}

/// The known-answer test for one composite, against its draft vector
/// (draft-ietf-lamps-pq-composite-kem-23, Appendix G, in
/// `composite_kem/kat.rs`).
///
/// The vector's private key must derive its public key, compared by SHA-256
/// rather than embedded whole, and decapsulate its ciphertext to its shared
/// secret. Then a ciphertext encapsulated here, from fixed randomness, must
/// decapsulate to the secret encapsulation gave.
pub fn self_test(alg: CompositeKem) -> Result<()> {
    let k = match alg {
        CompositeKem::MlKem768EcdhP256 => &kat::MLKEM768_P256,
        CompositeKem::MlKem768EcdhP384 => &kat::MLKEM768_P384,
        CompositeKem::MlKem1024EcdhP384 => &kat::MLKEM1024_P384,
        CompositeKem::MlKem1024EcdhP521 => &kat::MLKEM1024_P521,
    };
    let mut sk = Zeroizing::new([0u8; MAX_PRIVATE_KEY_LEN]);
    let sk = &mut sk[..alg.private_key_len()];
    ic_core::codec::hex_decode(k.dk, sk)?;
    let mut ct = [0u8; MAX_CIPHERTEXT_LEN];
    let ct = &mut ct[..alg.ciphertext_len()];
    ic_core::codec::hex_decode(k.c, ct)?;
    let mut want = [0u8; 32];
    ic_core::codec::hex_decode(k.k, &mut want)?;
    let mut want_pk = [0u8; 32];
    ic_core::codec::hex_decode(k.ek_sha256, &mut want_pk)?;

    let mut pk = [0u8; MAX_PUBLIC_KEY_LEN];
    let pk = &mut pk[..alg.public_key_len()];
    public_key(alg, sk, pk)?;
    let mut h = ic_hash::Sha256::new();
    h.update(pk);
    ensure!(
        ic_core::ct::verify(&want_pk, h.finalize().as_ref()),
        SelfTestFailed,
        "composite kem public key"
    );

    let mut got = [0u8; 32];
    decapsulate(alg, sk, ct, &mut got)?;
    let mut ok = ic_core::ct::verify(&want, &got);

    // Fixed randomness: the scalar 0x11...11 is in range on every curve.
    let mut scalar = [0x11u8; MAX_SCALAR];
    scalar[0] = 0x01;
    let mut sent = [0u8; 32];
    encapsulate_derand(
        alg,
        pk,
        &[0x5a; 32],
        &scalar[..alg.scalar_len()],
        ct,
        &mut sent,
    )?;
    decapsulate(alg, sk, ct, &mut got)?;
    ok &= ic_core::ct::verify(&sent, &got);
    got.zeroize();
    sent.zeroize();
    ensure!(ok, SelfTestFailed, "composite kem");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> std::vec::Vec<u8> {
        let mut out = std::vec![0u8; s.len() / 2];
        ic_core::codec::hex_decode(s.as_bytes(), &mut out).unwrap();
        out
    }

    /// The combiner and the labels against the draft's Appendix F, which
    /// shows each input and the output of two composites' combiners. The
    /// values were extracted from the draft text by a script that also checked
    /// that they concatenate to the appendix's "Combined KDF Input" and hash
    /// to its `ss` under Python's SHA3-256.
    #[test]
    fn the_combiner_matches_appendix_f() {
        // (composite, mlkemSS, tradSS, tradCT, tradPK, Label, ss)
        let examples = [
            (
                CompositeKem::MlKem768EcdhP256,
                "ca48920ded22e063f98a79a4091508678b7042cab63f78c571ff392e82612d43",
                "ef1c92443aaf987000e3470d34332b4c53ff0cdd4554b6bf377bf7bdb677d3d0",
                "041d155f6d3078d7e2cd4f9f758947029795dd9ab6d6e92d81d19171270cdefcd4abb682edbb22faf961ce75fc688109931bfa24468f646b97eca4d57d5f5e7610",
                "04ba2bfbf7b91182eb1fad54a2940c8b1dfd53de55fa3c02d199a3159ff73d38d29aa94f32e3e82bcc99b165320297149455997d7c3ea5ac97cd987d3e80396a3e",
                "4d4c4b454d3736382d50323536",
                "d6c69aa6e986b620a2777d8cf1fb6be1b2255d6efae0566deb34c882b38846ee",
            ),
            (
                CompositeKem::MlKem1024EcdhP384,
                "c0f87f0c53fa8e2ba192a494694d37d1e3cf99c65e0dc5f69b2cc044b3fb205d",
                "4d52b7ef430382f479603207c0b8f7aa5bc35d8758835007e39a2642ad65e635d674db7a5513889657fb24e4e228a098",
                "0401a5b81dcb51290a0eb142b9032d5a37503164b7a20ac0e3b52dc54f9b0b7c9fdd2699a59563a0b9ad0e54478846faeab72b92275e1fbb8b963bcc6e80e30c089fbe4ed8d47ec76951db94aede46e679d5692eeb1d1b150d5b2e6660dc67c469",
                "0468cc4acc5dd85edbcbf25bae7ee7dcacec2968ea7ee57fc91311cb9c47d4a24c3854e5ce3e5d0b309fda493224520f2870496eb16571108b3deafd72c1df17edc302fbb8b60bae44d93177e6df5278e4667a090a2d59a2076f41d693975e8d19",
                "4d4c4b454d313032342d50333834",
                "eb60f6c80a309ad4158d7b02f2cf8c947faead96ebbd85c3f62a94868ffddca4",
            ),
        ];
        for (alg, ss_pq, ss_t, ct_t, ek_t, label, ss) in examples {
            assert_eq!(alg.label(), &hex(label)[..], "{}", alg.name());
            let ss_pq: [u8; 32] = hex(ss_pq).try_into().unwrap();
            let mut got = [0u8; 32];
            c2pri_combine(
                &ss_pq,
                &hex(ss_t),
                &hex(ct_t),
                &hex(ek_t),
                alg.label(),
                &mut got,
            );
            assert_eq!(got.to_vec(), hex(ss), "{}", alg.name());
        }
    }

    /// The lengths the draft's Appendix A tabulates, and its section 6 OIDs
    /// written out from their dotted form.
    #[test]
    fn the_sizes_and_oids_are_the_drafts() {
        let table = [
            (CompositeKem::MlKem768EcdhP256, 1249, 115, 1153, 59u8),
            (CompositeKem::MlKem768EcdhP384, 1281, 128, 1185, 60),
            (CompositeKem::MlKem1024EcdhP384, 1665, 128, 1665, 63),
            (CompositeKem::MlKem1024EcdhP521, 1701, 146, 1701, 66),
        ];
        for (alg, pk, sk, ct, arc) in table {
            assert_eq!(alg.public_key_len(), pk, "{}", alg.name());
            assert_eq!(alg.private_key_len(), sk, "{}", alg.name());
            assert_eq!(alg.ciphertext_len(), ct, "{}", alg.name());
            // 1.3.6.1.5.5.7.6.<arc>: 1.3 is 43, and every arc is below 128.
            assert_eq!(alg.oid(), &[43, 6, 1, 5, 5, 7, 6, arc], "{}", alg.name());
            assert_eq!(CompositeKem::from_oid(alg.oid()), Some(alg));
            assert!(pk <= MAX_PUBLIC_KEY_LEN && sk <= MAX_PRIVATE_KEY_LEN);
            assert!(ct <= MAX_CIPHERTEXT_LEN);
        }
        assert_eq!(CompositeKem::from_oid(&[43, 6, 1, 5, 5, 7, 6, 49]), None);
    }

    /// Every self-test passes.
    #[test]
    fn self_tests_pass() {
        for alg in CompositeKem::ALL {
            self_test(alg).unwrap();
        }
    }
}
