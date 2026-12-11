//! HPKE with post-quantum and hybrid KEMs: draft-ietf-hpke-pq-05, Base and
//! PSK modes.
//!
//! The six KEMs of draft-ietf-hpke-pq-05 (July 2026, an Internet-Draft of
//! the IETF HPKE working group, not an RFC), under RFC 9180's key schedule
//! and AEADs:
//!
//! | KEM | ID | `Nsk` | `Npk` | `Nenc` | this crate's KEM |
//! |---|---|---|---|---|---|
//! | MLKEM1024-P384 | `0x0051` | 32 | 1665 | 1665 | [`crate::mlkem1024_p384`] |
//! | MLKEM768-P256 | `0x0050` | 32 | 1249 | 1153 | [`crate::mlkem768_p256`] |
//! | X-Wing (MLKEM768-X25519) | `0x647A` | 32 | 1216 | 1120 | [`crate::xwing`] |
//! | ML-KEM-1024 | `0x0042` | 64 | 1568 | 1568 | `ic_mlkem::MlKem1024` |
//! | ML-KEM-768 | `0x0041` | 64 | 1184 | 1088 | `ic_mlkem::MlKem768` |
//! | ML-KEM-512 | `0x0040` | 64 | 800 | 768 | `ic_mlkem::MlKem512` |
//!
//! All six have `Nsecret = 32`. The identifiers are IANA's assignments. A
//! private key is a seed, serialized as itself: the hybrids' 32 bytes, or
//! ML-KEM's 64-byte `d || z` (FIPS 203's seed form, draft section 3). The
//! KDF is the caller's choice -- HKDF-SHA256 (`0x0001`), HKDF-SHA384
//! (`0x0002`), HKDF-SHA512 (`0x0003`), or the one-stage SHAKE128 (`0x0010`)
//! and SHAKE256 (`0x0011`) KDFs of draft-ietf-hpke-hpke-06 -- named with the
//! KEM and AEAD (including [`Aead::ExportOnly`], `0xFFFF`) in a [`Suite`];
//! [`Suite::CNSA`] is MLKEM1024-P384, HKDF-SHA384 and AES-256-GCM.
//!
//! ```
//! # #[cfg(not(ic_approved_only))]
//! # fn main() -> ic_core::Result<()> {
//! use ic_hpke::pq::{self, KeyPair, PqKem, Suite};
//! let mut rng = ic_drbg::Rng::from_os()?;
//! // The gateway: a key pair once, and the 32-byte seed kept in its secret store.
//! let gateway = KeyPair::generate(PqKem::MlKem1024P384, &mut rng)?;
//! let seed: &[u8] = gateway.private_key();
//! let gateway = KeyPair::from_private(PqKem::MlKem1024P384, seed)?;
//!
//! // The phone seals a token to the gateway's public key, and sends `enc`,
//! // the ciphertext and the tag. (`pq::seal` returns a `Vec`, with `std`.)
//! let mut token = *b"push token";
//! let mut tag = [0u8; ic_hpke::TAG_LEN];
//! let enc = pq::seal_in_place(Suite::CNSA, gateway.public(), b"push/v1", b"", &mut token, &mut tag, &mut rng)?;
//! // The gateway opens it.
//! pq::open_in_place(Suite::CNSA, &gateway, enc.as_bytes(), b"push/v1", b"", &mut token, &tag)?;
//! assert_eq!(&token, b"push token");
//! # Ok(())
//! # }
//! # #[cfg(ic_approved_only)]
//! # fn main() {}
//! ```
//!
//! # What the draft adds, and what is reused
//!
//! The KEMs are this crate's existing ones unchanged: the draft takes
//! MLKEM1024-P384 from draft-irtf-cfrg-concrete-hybrid-kems and X-Wing from
//! draft-connolly-cfrg-xwing-kem as they are, and serializes keys and
//! encapsulations as the identity. What HPKE adds is `DeriveKeyPair(ikm)`:
//!
//! ```text
//! sk = SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", Nsk)
//! LabeledDerive(ikm, label, context, L) = SHAKE256(ikm || "HPKE-v1" || suite_id
//!     || I2OSP(len(label), 2) || label || I2OSP(L, 2) || context, L)
//! ```
//!
//! with `suite_id = "KEM" || I2OSP(kem_id, 2)`, from draft-ietf-hpke-hpke-06
//! section 4.4 (also an Internet-Draft). The KEM uses SHAKE256 whatever the
//! suite's KDF is. The key schedule, the [`Context`] and the exporter are the
//! crate's own, the same code the DHKEM suites run.
//!
//! # Not here
//!
//! The TurboSHAKE one-stage KDFs (`0x0012` and `0x0013`), and Auth/AuthPSK
//! modes (draft-ietf-hpke-pq-05 KEMs do not support Auth modes).
//!
//! # Failure
//!
//! [`setup_receiver`] decapsulates as the KEM does. An ML-KEM ciphertext that
//! was tampered with decapsulates to a pseudorandom secret (implicit
//! rejection), so the failure surfaces at the AEAD. A P-384 or P-256 half
//! that is not a point on the curve, or an X25519 half of small order, is
//! refused at once: whether a point is valid depends only on public bytes.
//! [`open`], [`open_in_place`], [`open_psk`] and [`open_psk_in_place`]
//! report every failure after the parameter checks as the same
//! `AuthenticationFailed`.
//!
//! # Checked against
//!
//! The draft's appendices A.1 (ML-KEM-512), A.2 (ML-KEM-768), A.3
//! (ML-KEM-1024), A.4 (MLKEM768-P256), A.5 (X-Wing), A.6 (MLKEM1024-P384),
//! A.11 (MLKEM768-P256 with SHAKE128) and A.12 (X-Wing with SHAKE256), end
//! to end, in `tests/hpke_pq.rs`; and A.13's KEM half (its KDF is
//! TurboSHAKE256, `0x0013`). The first encryption of each of A.1 to A.6,
//! A.11 and A.12 is a self-test.

use crate::{
    key_schedule_mode_into, labeled_derive, mlkem1024_p384 as hybrid, mlkem768_p256 as hybrid768,
    verify_psk_inputs, xwing, Aead, Context, Kdf, Mode, TAG_LEN,
};
use ic_core::traits::{Algorithm, RandomSource, SelfTest};
use ic_core::{ensure, Error, ErrorKind, Result, WipedSlot, Zeroize, Zeroizing};
use ic_mlkem::kem as mlkem768;
use ic_mlkem::kem1024 as mlkem;
use ic_mlkem::kem512 as mlkem512;
use ic_mlkem::{MlKem1024, MlKem512, MlKem768};

/// `MLKEM1024-P384`, IANA's HPKE KEM identifier `0x0051`.
pub const MLKEM1024_P384_KEM_ID: u16 = 0x0051;
/// `MLKEM768-P256`, IANA's HPKE KEM identifier `0x0050`.
pub const MLKEM768_P256_KEM_ID: u16 = 0x0050;
/// `ML-KEM-1024`, IANA's HPKE KEM identifier `0x0042`.
pub const MLKEM1024_KEM_ID: u16 = 0x0042;
/// `ML-KEM-768`, IANA's HPKE KEM identifier `0x0041`.
pub const MLKEM768_KEM_ID: u16 = 0x0041;
/// `ML-KEM-512`, IANA's HPKE KEM identifier `0x0040`.
pub const MLKEM512_KEM_ID: u16 = 0x0040;
/// `X-Wing` (`MLKEM768-X25519` in the draft), IANA's HPKE KEM identifier
/// `0x647A`.
pub const XWING_KEM_ID: u16 = 0x647A;

/// The longest public key, `Npk`, of any KEM here: MLKEM1024-P384's.
pub const MAX_PUBLIC_KEY_LEN: usize = hybrid::ENCAPS_KEY_LEN;
/// The longest encapsulation, `Nenc`, of any KEM here: MLKEM1024-P384's.
pub const MAX_ENC_LEN: usize = hybrid::CIPHERTEXT_LEN;
/// The longest private key, `Nsk`, of any KEM here: ML-KEM's 64-byte seed.
pub const MAX_PRIVATE_KEY_LEN: usize = 64;
/// `Nsecret`, the same for every KEM here.
pub const SHARED_SECRET_LEN: usize = 32;
/// The most randomness an encapsulation draws: MLKEM768-P256's 160 bytes
/// (32 for ML-KEM-768, 128 for P-256 `RandomScalar`).
const MAX_RANDOMNESS_LEN: usize = hybrid768::ENCAPS_RANDOMNESS_LEN;

/// X-Wing's encapsulation randomness: ML-KEM-768's message, then the X25519
/// ephemeral secret.
const XWING_RANDOMNESS_LEN: usize = 64;

/// The post-quantum and hybrid KEMs of draft-ietf-hpke-pq-05 that this crate
/// implements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PqKem {
    /// MLKEM1024-P384, `0x0051`: ML-KEM-1024 and ECDH on P-384, at security
    /// category 5. The CNSA 2.0 choice.
    MlKem1024P384,
    /// MLKEM768-P256, `0x0050`: ML-KEM-768 and ECDH on P-256, at security
    /// category 3.
    MlKem768P256,
    /// ML-KEM-1024 alone, `0x0042`. This library deploys no lattice scheme
    /// alone by default: prefer [`PqKem::MlKem1024P384`].
    MlKem1024,
    /// ML-KEM-768 alone, `0x0041`. This library deploys no lattice scheme
    /// alone by default: prefer [`PqKem::MlKem1024P384`].
    MlKem768,
    /// ML-KEM-512 alone, `0x0040`. Category 1; prefer [`PqKem::MlKem1024P384`].
    MlKem512,
    /// X-Wing, `0x647A`: ML-KEM-768 and X25519, at category 3. The
    /// post-quantum fallback, outside CNSA 2.0.
    XWing,
}

impl PqKem {
    /// The KEM's HPKE identifier.
    pub const fn id(self) -> u16 {
        match self {
            Self::MlKem1024P384 => MLKEM1024_P384_KEM_ID,
            Self::MlKem768P256 => MLKEM768_P256_KEM_ID,
            Self::MlKem1024 => MLKEM1024_KEM_ID,
            Self::MlKem768 => MLKEM768_KEM_ID,
            Self::MlKem512 => MLKEM512_KEM_ID,
            Self::XWing => XWING_KEM_ID,
        }
    }

    /// The KEM an HPKE identifier names, if this module implements it.
    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            MLKEM1024_P384_KEM_ID => Some(Self::MlKem1024P384),
            MLKEM768_P256_KEM_ID => Some(Self::MlKem768P256),
            MLKEM1024_KEM_ID => Some(Self::MlKem1024),
            MLKEM768_KEM_ID => Some(Self::MlKem768),
            MLKEM512_KEM_ID => Some(Self::MlKem512),
            XWING_KEM_ID => Some(Self::XWing),
            _ => None,
        }
    }

    /// The length of a public key, `Npk`.
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlKem1024P384 => hybrid::ENCAPS_KEY_LEN,
            Self::MlKem768P256 => hybrid768::ENCAPS_KEY_LEN,
            Self::MlKem1024 => mlkem::ENCAPS_KEY_LEN,
            Self::MlKem768 => mlkem768::ENCAPS_KEY_LEN,
            Self::MlKem512 => mlkem512::ENCAPS_KEY_LEN,
            Self::XWing => xwing::ENCAPS_KEY_LEN,
        }
    }

    /// The length of an encapsulation, `Nenc`.
    pub const fn enc_len(self) -> usize {
        match self {
            Self::MlKem1024P384 => hybrid::CIPHERTEXT_LEN,
            Self::MlKem768P256 => hybrid768::CIPHERTEXT_LEN,
            Self::MlKem1024 => mlkem::CIPHERTEXT_LEN,
            Self::MlKem768 => mlkem768::CIPHERTEXT_LEN,
            Self::MlKem512 => mlkem512::CIPHERTEXT_LEN,
            Self::XWing => xwing::CIPHERTEXT_LEN,
        }
    }

    /// The length of a private key, `Nsk`: the seed.
    pub const fn private_key_len(self) -> usize {
        match self {
            Self::MlKem1024P384 => hybrid::DECAPS_KEY_LEN,
            Self::MlKem768P256 => hybrid768::DECAPS_KEY_LEN,
            Self::MlKem1024 | Self::MlKem768 | Self::MlKem512 => 64,
            Self::XWing => xwing::DECAPS_KEY_LEN,
        }
    }

    /// The randomness one encapsulation draws: 80 bytes for MLKEM1024-P384,
    /// 160 for MLKEM768-P256 (32 for ML-KEM-768, 128 for P-256 `RandomScalar`),
    /// 32 for ML-KEM-512/-768/-1024, 64 for X-Wing. The draft's vectors give
    /// it as `ikmE`.
    pub const fn randomness_len(self) -> usize {
        match self {
            Self::MlKem1024P384 => hybrid::ENCAPS_RANDOMNESS_LEN,
            Self::MlKem768P256 => hybrid768::ENCAPS_RANDOMNESS_LEN,
            Self::MlKem1024 | Self::MlKem768 | Self::MlKem512 => 32,
            Self::XWing => XWING_RANDOMNESS_LEN,
        }
    }
}

/// An HPKE cipher suite with a KEM of this module: the KEM, the key
/// schedule's KDF and the AEAD. Both sides must name the same one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Suite {
    /// The KEM.
    pub kem: PqKem,
    /// The key schedule's KDF. The KEM's own derivation is SHAKE256 whatever
    /// this is.
    pub kdf: Kdf,
    /// The AEAD.
    pub aead: Aead,
}

impl Suite {
    /// MLKEM1024-P384, HKDF-SHA384 and AES-256-GCM: the suite under the CNSA
    /// 2.0 default, and the draft's appendix A.6.
    pub const CNSA: Self = Self::new(PqKem::MlKem1024P384, Kdf::Sha384, Aead::Aes256Gcm);

    /// A suite of the three.
    pub const fn new(kem: PqKem, kdf: Kdf, aead: Aead) -> Self {
        Self { kem, kdf, aead }
    }

    /// `"HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2)`.
    pub fn suite_id(self) -> [u8; 10] {
        crate::suite_id(self.kem.id(), self.kdf, self.aead)
    }
}

/// An encapsulated key, `enc`: what the sender sends beside the ciphertext.
#[derive(Clone)]
pub struct Enc {
    bytes: [u8; MAX_ENC_LEN],
    len: usize,
}

impl Enc {
    /// The `Nenc` bytes to send.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl AsRef<[u8]> for Enc {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl core::fmt::Debug for Enc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Enc").field("len", &self.len).finish()
    }
}

/// A recipient's key pair: the seed, which is the private key, the public
/// key it expands to, and the decapsulation keys it expands to.
///
/// The seed is expanded once, when the pair is made, and kept expanded, so
/// that a decapsulation does not repeat ML-KEM's key generation and the
/// other half's public key. The seed and its expansion are wiped when the
/// pair is dropped.
pub struct KeyPair {
    kem: PqKem,
    private: Zeroizing<[u8; MAX_PRIVATE_KEY_LEN]>,
    public: [u8; MAX_PUBLIC_KEY_LEN],
    /// The ML-KEM half's decapsulation key, from the front: ML-KEM-1024's,
    /// or X-Wing's ML-KEM-768.
    dk: Zeroizing<[u8; mlkem::DECAPS_KEY_LEN]>,
    /// The other half's secret, from the front: P-384's scalar, or X-Wing's
    /// X25519 secret. Unused for ML-KEM-1024 alone.
    dk_t: Zeroizing<[u8; hybrid::T_SCALAR]>,
}

impl core::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeyPair")
            .field("kem", &self.kem)
            .finish_non_exhaustive()
    }
}

impl KeyPair {
    /// A fresh key pair, `GenerateKeyPair`: `Nsk` random bytes as the seed.
    ///
    /// The pair is given a pairwise consistency test before it is returned
    /// -- an encapsulation to its public key must decapsulate under its seed
    /// to the same secret -- and withheld with `SelfTestFailed` if it fails,
    /// which also puts the module into its error state.
    pub fn generate<R: RandomSource + ?Sized>(kem: PqKem, rng: &mut R) -> Result<Self> {
        ic_core::module::operational()?;
        let mut seed = Zeroizing::new([0u8; MAX_PRIVATE_KEY_LEN]);
        let seed = &mut seed.get_mut()[..kem.private_key_len()];
        rng.fill(seed)?;
        let mut slot = WipedSlot::new();
        let key = Self::from_private_in(kem, seed, slot.slot())?;
        let mut randomness = Zeroizing::new([0u8; MAX_RANDOMNESS_LEN]);
        let randomness = &mut randomness.get_mut()[..kem.randomness_len()];
        rng.fill(randomness)?;
        ic_core::module::conditional_self_test(key.pairwise_consistency(randomness))?;
        Self::out_of(&mut slot)
    }

    /// The pairwise consistency test: encapsulate to the public key with
    /// `randomness`, decapsulate with the seed, and compare the secrets.
    fn pairwise_consistency(&self, randomness: &[u8]) -> Result<()> {
        let mut enc = [0u8; MAX_ENC_LEN];
        let mut sent = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        encap(
            self.kem,
            self.public(),
            randomness,
            &mut enc,
            sent.get_mut(),
        )
        .map_err(|_| self_test_failed())?;
        let mut got = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        decap(self, &enc[..self.kem.enc_len()], got.get_mut()).map_err(|_| self_test_failed())?;
        ensure!(
            ic_core::ct::verify(sent.get(), got.get()),
            SelfTestFailed,
            "hpke-pq key pair failed its pairwise consistency test; the key is withheld"
        );
        Ok(())
    }

    /// The key pair for a seed, `DeserializePrivateKey`: exactly `Nsk` bytes,
    /// else `InvalidLength`.
    ///
    /// For MLKEM1024-P384 a seed whose P-384 half expands to zero or to at
    /// least the group order is refused with an error, as the KEM refuses it
    /// (probability about 2^-190).
    pub fn from_private(kem: PqKem, private: &[u8]) -> Result<Self> {
        let mut slot = WipedSlot::new();
        Self::from_private_in(kem, private, slot.slot())?;
        Self::out_of(&mut slot)
    }

    /// [`from_private`](Self::from_private) into `slot`, a [`WipedSlot`] of
    /// the caller's. Built in a local and returned from there, a key pair
    /// left a copy of its expanded keys in the frame that built it; built in
    /// the slot and moved out with [`out_of`](Self::out_of), it leaves none
    /// in an optimised build (`tests/no_std_residue.rs`).
    #[inline(always)]
    fn from_private_in<'a>(
        kem: PqKem,
        private: &[u8],
        slot: &'a mut Option<Self>,
    ) -> Result<&'a mut Self> {
        ic_core::module::operational()?;
        ensure!(
            private.len() == kem.private_key_len(),
            InvalidLength,
            "hpke-pq private key must be Nsk bytes"
        );
        let key = slot.insert(Self {
            kem,
            private: Zeroizing::new([0u8; MAX_PRIVATE_KEY_LEN]),
            public: [0u8; MAX_PUBLIC_KEY_LEN],
            dk: Zeroizing::new([0u8; mlkem::DECAPS_KEY_LEN]),
            dk_t: Zeroizing::new([0u8; hybrid::T_SCALAR]),
        });
        key.private.get_mut()[..private.len()].copy_from_slice(private);
        key.expand()?;
        Ok(key)
    }

    /// The key pair [`from_private_in`](Self::from_private_in) built in
    /// `slot`, moved into the return value. By reference: the slot drops in
    /// the caller, after the return value is written, and wipes its bytes
    /// then; moved in here, it would leave them behind.
    #[inline(always)]
    fn out_of(slot: &mut WipedSlot<Self>) -> Result<Self> {
        let Some(key) = slot.take() else {
            return Err(Error::new(ErrorKind::Internal, "hpke-pq: no key pair"));
        };
        Ok(key)
    }

    /// Expand the seed into the public key and the decapsulation keys, in
    /// place.
    fn expand(&mut self) -> Result<()> {
        let Self {
            kem,
            private,
            public,
            dk,
            dk_t,
        } = self;
        let seed = &private.get()[..kem.private_key_len()];
        match kem {
            PqKem::MlKem1024P384 => {
                let (ek_pq, ek_t) = public.split_at_mut(mlkem::ENCAPS_KEY_LEN);
                hybrid::expand_parts(
                    exact(seed)?,
                    exact_mut(ek_pq)?,
                    exact_mut(&mut ek_t[..hybrid::T_PUB])?,
                    dk.get_mut(),
                    dk_t.get_mut(),
                )
            }
            PqKem::MlKem768P256 => {
                let (ek_pq, ek_t) = public.split_at_mut(mlkem768::ENCAPS_KEY_LEN);
                hybrid768::expand_parts(
                    exact(seed)?,
                    exact_mut(ek_pq)?,
                    exact_mut(&mut ek_t[..hybrid768::T_PUB])?,
                    exact_mut(&mut dk.get_mut()[..mlkem768::DECAPS_KEY_LEN])?,
                    exact_mut(&mut dk_t.get_mut()[..hybrid768::T_SCALAR])?,
                )
            }
            PqKem::MlKem1024 => MlKem1024::keygen_deterministic(
                exact(&seed[..32])?,
                exact(&seed[32..])?,
                exact_mut(&mut public[..mlkem::ENCAPS_KEY_LEN])?,
                dk.get_mut(),
            ),
            PqKem::MlKem768 => MlKem768::keygen_deterministic(
                exact(&seed[..32])?,
                exact(&seed[32..])?,
                exact_mut(&mut public[..mlkem768::ENCAPS_KEY_LEN])?,
                exact_mut(&mut dk.get_mut()[..mlkem768::DECAPS_KEY_LEN])?,
            ),
            PqKem::MlKem512 => MlKem512::keygen_deterministic(
                exact(&seed[..32])?,
                exact(&seed[32..])?,
                exact_mut(&mut public[..mlkem512::ENCAPS_KEY_LEN])?,
                exact_mut(&mut dk.get_mut()[..mlkem512::DECAPS_KEY_LEN])?,
            ),
            PqKem::XWing => {
                let (ek_m, pk_x) = public.split_at_mut(mlkem768::ENCAPS_KEY_LEN);
                xwing::expand_parts(
                    exact(seed)?,
                    exact_mut(ek_m)?,
                    exact_mut(&mut pk_x[..32])?,
                    exact_mut(&mut dk.get_mut()[..mlkem768::DECAPS_KEY_LEN])?,
                    exact_mut(&mut dk_t.get_mut()[..32])?,
                )
            }
        }
    }

    /// The key pair derived from `ikm`, `DeriveKeyPair` of draft-ietf-hpke-pq-05
    /// sections 3 and 4: `SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", Nsk)`
    /// under the suite identifier `"KEM" || I2OSP(kem_id, 2)`.
    ///
    /// Deterministic. `ikm` must carry at least `Nsk` bytes of entropy, so
    /// shorter input is refused with `InvalidLength`, as this crate's DHKEM
    /// `derive` refuses it; that is the one thing about it that can be
    /// checked.
    pub fn derive(kem: PqKem, ikm: &[u8]) -> Result<Self> {
        ic_core::module::operational()?;
        ensure!(
            ikm.len() >= kem.private_key_len(),
            InvalidLength,
            "hpke-pq DeriveKeyPair needs at least Nsk bytes of ikm"
        );
        let mut seed = Zeroizing::new([0u8; MAX_PRIVATE_KEY_LEN]);
        let seed = &mut seed.get_mut()[..kem.private_key_len()];
        labeled_derive(
            Kdf::Shake256,
            &crate::kem_suite_id(kem.id()),
            &[ikm],
            b"DeriveKeyPair",
            &[],
            seed,
        )?;
        let mut slot = WipedSlot::new();
        Self::from_private_in(kem, seed, slot.slot())?;
        Self::out_of(&mut slot)
    }

    /// The KEM this key belongs to.
    pub fn kem(&self) -> PqKem {
        self.kem
    }

    /// The public key, `SerializePublicKey`: `Npk` bytes.
    pub fn public(&self) -> &[u8] {
        &self.public[..self.kem.public_key_len()]
    }

    /// The private key, `SerializePrivateKey`: the `Nsk`-byte seed, which is
    /// all that needs storing. Secret: keep it in a secret store and give it
    /// back to [`from_private`](Self::from_private).
    pub fn private_key(&self) -> &[u8] {
        &self.private.get()[..self.kem.private_key_len()]
    }
}

fn self_test_failed() -> Error {
    Error::new(
        ErrorKind::SelfTestFailed,
        "hpke-pq key pair failed its pairwise consistency test; the key is withheld",
    )
}

/// A slice as an array reference of its exact length, or `InvalidLength`.
fn exact<const N: usize>(bytes: &[u8]) -> Result<&[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| Error::new(ErrorKind::InvalidLength, "hpke-pq length"))
}

/// The mutable form of [`exact`].
fn exact_mut<const N: usize>(bytes: &mut [u8]) -> Result<&mut [u8; N]> {
    bytes
        .try_into()
        .map_err(|_| Error::new(ErrorKind::InvalidLength, "hpke-pq length"))
}

/// `Encap(pkR)` with the given randomness: the encapsulation into the front
/// of `enc`, and the shared secret.
///
/// The public key is validated as the KEM validates it: FIPS 203 section
/// 7.2's modulus check on every ML-KEM key, a point on the curve for P-384,
/// and X25519's refusal of a small-order point.
fn encap(
    kem: PqKem,
    public: &[u8],
    randomness: &[u8],
    enc: &mut [u8; MAX_ENC_LEN],
    shared: &mut [u8; SHARED_SECRET_LEN],
) -> Result<()> {
    ensure!(
        public.len() == kem.public_key_len(),
        InvalidLength,
        "hpke-pq recipient public key has the wrong length for its KEM"
    );
    ensure!(
        randomness.len() == kem.randomness_len(),
        InvalidLength,
        "hpke-pq encapsulation randomness has the wrong length for its KEM"
    );
    match kem {
        PqKem::MlKem1024P384 => hybrid::encapsulate_derand(
            exact(public)?,
            exact(randomness)?,
            exact_mut(&mut enc[..hybrid::CIPHERTEXT_LEN])?,
            shared,
        ),
        PqKem::MlKem768P256 => hybrid768::encapsulate_derand(
            exact(public)?,
            exact(randomness)?,
            exact_mut(&mut enc[..hybrid768::CIPHERTEXT_LEN])?,
            shared,
        ),
        PqKem::MlKem1024 => {
            let ek = exact(public)?;
            MlKem1024::validate_encapsulation_key(ek)?;
            MlKem1024::encapsulate_deterministic(
                exact(randomness)?,
                ek,
                exact_mut(&mut enc[..mlkem::CIPHERTEXT_LEN])?,
                shared,
            )
        }
        PqKem::MlKem768 => {
            let ek = exact(public)?;
            MlKem768::validate_encapsulation_key(ek)?;
            MlKem768::encapsulate_deterministic(
                exact(randomness)?,
                ek,
                exact_mut(&mut enc[..mlkem768::CIPHERTEXT_LEN])?,
                shared,
            )
        }
        PqKem::MlKem512 => {
            let ek = exact(public)?;
            MlKem512::validate_encapsulation_key(ek)?;
            MlKem512::encapsulate_deterministic(
                exact(randomness)?,
                ek,
                exact_mut(&mut enc[..mlkem512::CIPHERTEXT_LEN])?,
                shared,
            )
        }
        PqKem::XWing => xwing::encapsulate_derand(
            exact(public)?,
            exact(randomness)?,
            exact_mut(&mut enc[..xwing::CIPHERTEXT_LEN])?,
            shared,
        ),
    }
}

/// `Decap(enc, skR)`: `enc` must be exactly `Nenc` bytes.
fn decap(key: &KeyPair, enc: &[u8], shared: &mut [u8; SHARED_SECRET_LEN]) -> Result<()> {
    let kem = key.kem;
    ensure!(
        enc.len() == kem.enc_len(),
        InvalidLength,
        "hpke-pq enc has the wrong length for its KEM"
    );
    // The expansion [`KeyPair::expand`] kept: the public key's second half
    // is the combiner's.
    match kem {
        PqKem::MlKem1024P384 => hybrid::decapsulate_parts(
            key.dk.get(),
            key.dk_t.get(),
            exact(&key.public[mlkem::ENCAPS_KEY_LEN..hybrid::ENCAPS_KEY_LEN])?,
            exact(enc)?,
            shared,
        ),
        PqKem::MlKem768P256 => hybrid768::decapsulate_parts(
            exact(&key.dk.get()[..mlkem768::DECAPS_KEY_LEN])?,
            exact(&key.dk_t.get()[..hybrid768::T_SCALAR])?,
            exact(&key.public[mlkem768::ENCAPS_KEY_LEN..hybrid768::ENCAPS_KEY_LEN])?,
            exact(enc)?,
            shared,
        ),
        PqKem::MlKem1024 => MlKem1024::decapsulate(key.dk.get(), exact(enc)?, shared),
        PqKem::MlKem768 => MlKem768::decapsulate(
            exact(&key.dk.get()[..mlkem768::DECAPS_KEY_LEN])?,
            exact(enc)?,
            shared,
        ),
        PqKem::MlKem512 => MlKem512::decapsulate(
            exact(&key.dk.get()[..mlkem512::DECAPS_KEY_LEN])?,
            exact(enc)?,
            shared,
        ),
        PqKem::XWing => xwing::decapsulate_parts(
            exact(&key.dk.get()[..mlkem768::DECAPS_KEY_LEN])?,
            exact(&key.dk_t.get()[..32])?,
            exact(&key.public[mlkem768::ENCAPS_KEY_LEN..xwing::ENCAPS_KEY_LEN])?,
            exact(enc)?,
            shared,
        ),
    }
}

/// Set up a sender's context to `recipient_public` under `suite`, with fresh
/// encapsulation randomness from `rng`. `SetupBaseS`.
///
/// Returns the encapsulated key, which the recipient needs, and the context.
/// A public key of the wrong length is refused with `InvalidLength`, one the
/// KEM's validation rejects with its error.
pub fn setup_sender<R: RandomSource + ?Sized>(
    suite: Suite,
    recipient_public: &[u8],
    info: &[u8],
    rng: &mut R,
) -> Result<(Enc, Context)> {
    let _scrub = ScrubOnDrop;
    in_slot(
        |context| setup_sender_unscrubbed(suite, recipient_public, info, rng, context),
        |enc, context| (enc, context),
    )
}

/// A setup's context, built by `build` in a [`WipedSlot`] in this frame and
/// moved from there into the return value with `finish`. The slot is wiped
/// as it drops, once the return value is written: built in place and
/// returned by value, the context left a whole copy -- key schedule, nonce
/// and exporter secret -- in the setup's frame, above the scrub
/// (docs/CONSTANT_TIME.md, "Keyed in place").
///
/// With `std` the setup returns what this does, and scrubs as it returns
/// ([`ScrubOnDrop`]), so that this frame, below the setup's, is cleared
/// with the rest: unoptimised, every move here is a copy in it. Without
/// `std` there is no scrub; inlined into the setup, the context is moved
/// from the slot into the return value with no copy left between, as
/// measured on x86-64 (docs/CONSTANT_TIME.md, "Keyed in place").
#[cfg_attr(feature = "std", inline(never))]
#[cfg_attr(not(feature = "std"), inline(always))]
fn in_slot<T, U>(
    build: impl FnOnce(&mut Option<Context>) -> Result<T>,
    finish: impl FnOnce(T, Context) -> U,
) -> Result<U> {
    // Drops last, after `context.take()` has moved the `Context` into the
    // return value and `WipedSlot` has wiped its storage: clears any vector
    // registers that the move of `Context` (notably `ChaCha20Poly1305`'s raw
    // 32-byte key) touched.
    let _wipe = ic_core::vregs::Wipe::new();
    let mut context = WipedSlot::new();
    let made = build(context.slot())?;
    let Some(ctx) = context.take() else {
        return Err(Error::new(ErrorKind::Internal, "hpke-pq: no context"));
    };
    Ok(finish(made, ctx))
}

/// Scrubs the stack when dropped. A setup holds one from its start, so it
/// drops last, after the return value is written: the scrub then clears
/// whatever the setup's callees left, the moves that wrote that value
/// included, and the setup's own frame holds no copy. Without `std`, which
/// has no scrub, it has no drop either, so that the setup has nothing to
/// run after its return value is written.
struct ScrubOnDrop;

#[cfg(feature = "std")]
impl Drop for ScrubOnDrop {
    fn drop(&mut self) {
        scrub_stack();
    }
}

/// [`setup_sender`] without the scrub: the randomness, the encapsulation
/// and the key schedule are in this frame and below it. The context is
/// built in `context`, the caller's.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn setup_sender_mode_unscrubbed<R: RandomSource + ?Sized>(
    mode: Mode,
    suite: Suite,
    recipient_public: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    rng: &mut R,
    context: &mut Option<Context>,
) -> Result<Enc> {
    ic_core::module::operational()?;
    verify_psk_inputs(mode, psk, psk_id)?;
    let mut randomness = Zeroizing::new([0u8; MAX_RANDOMNESS_LEN]);
    let randomness = &mut randomness.get_mut()[..suite.kem.randomness_len()];
    rng.fill(randomness)?;
    setup_sender_mode_derand_unscrubbed(
        mode,
        suite,
        recipient_public,
        info,
        psk,
        psk_id,
        randomness,
        context,
    )
}

#[inline(never)]
fn setup_sender_unscrubbed<R: RandomSource + ?Sized>(
    suite: Suite,
    recipient_public: &[u8],
    info: &[u8],
    rng: &mut R,
    context: &mut Option<Context>,
) -> Result<Enc> {
    setup_sender_mode_unscrubbed(
        Mode::Base,
        suite,
        recipient_public,
        info,
        b"",
        b"",
        rng,
        context,
    )
}

/// [`setup_sender`] with the encapsulation randomness given rather than
/// drawn: exactly [`PqKem::randomness_len`] bytes, the draft vectors' `ikmE`.
///
/// For replaying test vectors. Randomness used twice to one recipient gives
/// two messages the same key and nonces, so anything else should call
/// [`setup_sender`].
pub fn setup_sender_derand(
    suite: Suite,
    recipient_public: &[u8],
    info: &[u8],
    randomness: &[u8],
) -> Result<(Enc, Context)> {
    let _scrub = ScrubOnDrop;
    in_slot(
        |context| {
            setup_sender_mode_derand_unscrubbed(
                Mode::Base,
                suite,
                recipient_public,
                info,
                b"",
                b"",
                randomness,
                context,
            )
        },
        |enc, context| (enc, context),
    )
}

/// Set up a sender's context in PSK mode (`SetupPSKS`) under `suite`, with
/// fresh encapsulation randomness from `rng`. `psk` must be at least
/// [`crate::MIN_PSK_LEN`] bytes and `psk_id` non-empty.
pub fn setup_sender_psk<R: RandomSource + ?Sized>(
    suite: Suite,
    recipient_public: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    rng: &mut R,
) -> Result<(Enc, Context)> {
    let _scrub = ScrubOnDrop;
    in_slot(
        |context| {
            setup_sender_mode_unscrubbed(
                Mode::Psk,
                suite,
                recipient_public,
                info,
                psk,
                psk_id,
                rng,
                context,
            )
        },
        |enc, context| (enc, context),
    )
}

/// [`setup_sender_psk`] with caller-supplied encapsulation randomness (for
/// test vectors).
pub fn setup_sender_psk_derand(
    suite: Suite,
    recipient_public: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    randomness: &[u8],
) -> Result<(Enc, Context)> {
    let _scrub = ScrubOnDrop;
    in_slot(
        |context| {
            setup_sender_mode_derand_unscrubbed(
                Mode::Psk,
                suite,
                recipient_public,
                info,
                psk,
                psk_id,
                randomness,
                context,
            )
        },
        |enc, context| (enc, context),
    )
}

/// [`setup_sender_derand`] / [`setup_sender_psk_derand`] without the scrub,
/// the context built in `context`.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn setup_sender_mode_derand_unscrubbed(
    mode: Mode,
    suite: Suite,
    recipient_public: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    randomness: &[u8],
    context: &mut Option<Context>,
) -> Result<Enc> {
    ic_core::module::operational()?;
    verify_psk_inputs(mode, psk, psk_id)?;
    let mut enc = Enc {
        bytes: [0u8; MAX_ENC_LEN],
        len: suite.kem.enc_len(),
    };
    let mut shared = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
    encap(
        suite.kem,
        recipient_public,
        randomness,
        &mut enc.bytes,
        shared.get_mut(),
    )?;
    key_schedule_mode_into(
        mode,
        suite.kem.id(),
        suite.kdf,
        suite.aead,
        shared.get(),
        info,
        psk,
        psk_id,
        context,
    )?;
    Ok(enc)
}

/// Set up a recipient's context from the sender's encapsulated key.
/// `SetupBaseR`.
///
/// `recipient` must belong to `suite`'s KEM, else `InvalidParameter`; `enc`
/// must be exactly `Nenc` bytes, else `InvalidLength`. Decapsulation then
/// fails only where the KEM's does: a P-384, P-256 or X25519 half the curve
/// refuses. A tampered ML-KEM half yields a context that opens nothing.
pub fn setup_receiver(
    suite: Suite,
    enc: &[u8],
    recipient: &KeyPair,
    info: &[u8],
) -> Result<Context> {
    let _scrub = ScrubOnDrop;
    in_slot(
        |context| setup_receiver_unscrubbed(suite, enc, recipient, info, context),
        |(), context| context,
    )
}

/// Set up a recipient's context in PSK mode (`SetupPSKR`). `psk` must be at
/// least [`crate::MIN_PSK_LEN`] bytes and `psk_id` non-empty.
pub fn setup_receiver_psk(
    suite: Suite,
    enc: &[u8],
    recipient: &KeyPair,
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
) -> Result<Context> {
    let _scrub = ScrubOnDrop;
    in_slot(
        |context| {
            setup_receiver_mode_unscrubbed(
                Mode::Psk,
                suite,
                enc,
                recipient,
                info,
                psk,
                psk_id,
                context,
            )
        },
        |(), context| context,
    )
}

/// [`setup_receiver`] without the scrub: the decapsulation, from the key
/// pair's expanded keys, and the key schedule are in this frame and below
/// it. The context is built in `context`, the caller's.
#[inline(never)]
fn setup_receiver_unscrubbed(
    suite: Suite,
    enc: &[u8],
    recipient: &KeyPair,
    info: &[u8],
    context: &mut Option<Context>,
) -> Result<()> {
    setup_receiver_mode_unscrubbed(Mode::Base, suite, enc, recipient, info, b"", b"", context)
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn setup_receiver_mode_unscrubbed(
    mode: Mode,
    suite: Suite,
    enc: &[u8],
    recipient: &KeyPair,
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    context: &mut Option<Context>,
) -> Result<()> {
    ic_core::module::operational()?;
    verify_psk_inputs(mode, psk, psk_id)?;
    ensure!(
        recipient.kem == suite.kem,
        InvalidParameter,
        "hpke-pq: the recipient's key is not for the suite's KEM"
    );
    let mut shared = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
    decap(recipient, enc, shared.get_mut())?;
    key_schedule_mode_into(
        mode,
        suite.kem.id(),
        suite.kdf,
        suite.aead,
        shared.get(),
        info,
        psk,
        psk_id,
        context,
    )
}

/// Single-shot `Seal` in base mode, in place: encrypt `in_out` to
/// `recipient_public`, write the tag, and return the encapsulated key.
///
/// One message per encapsulation: the context is dropped after it, so its
/// key and nonce are never used again. Refused with `InvalidParameter` for
/// [`Aead::ExportOnly`] before drawing randomness or running the KEM.
pub fn seal_in_place<R: RandomSource + ?Sized>(
    suite: Suite,
    recipient_public: &[u8],
    info: &[u8],
    aad: &[u8],
    in_out: &mut [u8],
    tag: &mut [u8; TAG_LEN],
    rng: &mut R,
) -> Result<Enc> {
    let outcome = seal_in_place_unscrubbed(suite, recipient_public, info, aad, in_out, tag, rng);
    scrub_stack();
    outcome
}

/// [`seal_in_place`] without the scrub, which runs once, after the context
/// is dropped. The context is built in this frame and never moved: it is
/// dropped, so wiped, where it was keyed.
#[inline(never)]
fn seal_in_place_unscrubbed<R: RandomSource + ?Sized>(
    suite: Suite,
    recipient_public: &[u8],
    info: &[u8],
    aad: &[u8],
    in_out: &mut [u8],
    tag: &mut [u8; TAG_LEN],
    rng: &mut R,
) -> Result<Enc> {
    ic_core::module::operational()?;
    ensure!(
        !suite.aead.is_export_only(),
        InvalidParameter,
        "hpke: export-only suite cannot seal or open"
    );
    let mut context = None;
    let enc = setup_sender_unscrubbed(suite, recipient_public, info, rng, &mut context)?;
    context
        .as_mut()
        .ok_or(Error::new(ErrorKind::Internal, "hpke-pq: no context"))?
        .seal_in_place(aad, in_out, tag)?;
    Ok(enc)
}

/// Single-shot `Open` in base mode, in place.
///
/// Every failure that depends on `enc`, `aad`, the ciphertext or the tag --
/// a wrong length, a point the curve refuses, a tag that does not verify --
/// is the same `AuthenticationFailed`, and `in_out` then holds no
/// unauthenticated plaintext. Parameter failures that do not depend on the
/// message say what they are: the module in its error state, an
/// [`Aead::ExportOnly`] suite (`InvalidParameter`, wiping `in_out`), and a key
/// that is not for `suite`'s KEM (`InvalidParameter`).
pub fn open_in_place(
    suite: Suite,
    recipient: &KeyPair,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    in_out: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<()> {
    ic_core::module::operational()?;
    if suite.aead.is_export_only() {
        in_out.zeroize();
        return Err(Error::new(
            ErrorKind::InvalidParameter,
            "hpke: export-only suite cannot seal or open",
        ));
    }
    ensure!(
        recipient.kem == suite.kem,
        InvalidParameter,
        "hpke-pq: the recipient's key is not for the suite's KEM"
    );
    let outcome = open_in_place_unscrubbed(suite, recipient, enc, info, aad, in_out, tag);
    scrub_stack();
    outcome.map_err(|_| Error::new(ErrorKind::AuthenticationFailed, "hpke-pq open failed"))
}

/// [`open_in_place`] after its checks, without the scrub, which runs once,
/// after the context is dropped. The context is built in this frame and
/// never moved.
#[inline(never)]
fn open_in_place_unscrubbed(
    suite: Suite,
    recipient: &KeyPair,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    in_out: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<()> {
    let mut context = None;
    setup_receiver_unscrubbed(suite, enc, recipient, info, &mut context)?;
    context
        .as_mut()
        .ok_or(Error::new(ErrorKind::Internal, "hpke-pq: no context"))?
        .open_in_place(aad, in_out, tag)
}

/// Bytes of stack below the setups, [`seal_in_place`] and
/// [`open_in_place`] scrubbed on return, in hosted builds
/// (`ic_core::stack_scrub`). For [`Suite::CNSA`] on x86-64 the deepest
/// secret-dependent byte they left below their caller was 31.9 KiB down
/// for a setup and 33.6 KiB for a seal of a 64-byte message; scrubbing this
/// much from below the call left nothing deeper than 3.6 KiB after a seal
/// or open, and after a setup only what the returned context carries
/// (docs/CONSTANT_TIME.md, "HMAC, SHA-2 and HPKE residue").
#[cfg(feature = "std")]
const STACK_SCRUB: usize = 32768;

/// Overwrite the dead frames an operation left, in hosted builds; nothing
/// without `std`, where a frame that size does not belong on a constrained
/// stack. The KEMs' own scrubs clear their multiplications; what this
/// clears is the rest: the key schedule's MACs, the AEAD's key setup, and
/// the copies of the context that returning it by value leaves.
#[inline(always)]
fn scrub_stack() {
    #[cfg(feature = "std")]
    ic_core::stack_scrub::<STACK_SCRUB>();
}

/// Single-shot `Seal`: the encapsulated key, and the ciphertext with its tag
/// appended. Refused with `InvalidParameter` for [`Aead::ExportOnly`] before
/// drawing randomness or running the KEM.
#[cfg(feature = "std")]
pub fn seal<R: RandomSource + ?Sized>(
    suite: Suite,
    recipient_public: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut R,
) -> Result<(Enc, std::vec::Vec<u8>)> {
    ic_core::module::operational()?;
    ensure!(
        !suite.aead.is_export_only(),
        InvalidParameter,
        "hpke: export-only suite cannot seal or open"
    );
    let mut out = std::vec::Vec::with_capacity(plaintext.len() + TAG_LEN);
    out.extend_from_slice(plaintext);
    let mut tag = [0u8; TAG_LEN];
    let enc = seal_in_place(suite, recipient_public, info, aad, &mut out, &mut tag, rng)?;
    out.extend_from_slice(&tag);
    Ok((enc, out))
}

/// Single-shot `Open` of a ciphertext with its tag appended, as [`seal`]
/// returns it. Fails as [`open_in_place`] does; a ciphertext shorter than a
/// tag is the same `AuthenticationFailed`. Refused with `InvalidParameter` for
/// [`Aead::ExportOnly`].
#[cfg(feature = "std")]
pub fn open(
    suite: Suite,
    recipient: &KeyPair,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<std::vec::Vec<u8>> {
    ic_core::module::operational()?;
    ensure!(
        !suite.aead.is_export_only(),
        InvalidParameter,
        "hpke: export-only suite cannot seal or open"
    );
    ensure!(
        ciphertext.len() >= TAG_LEN,
        AuthenticationFailed,
        "hpke-pq open failed"
    );
    let (body, tag) = ciphertext.split_at(ciphertext.len() - TAG_LEN);
    let mut tag_bytes = [0u8; TAG_LEN];
    tag_bytes.copy_from_slice(tag);
    let mut out = body.to_vec();
    open_in_place(suite, recipient, enc, info, aad, &mut out, &tag_bytes)?;
    Ok(out)
}

/// Single-shot `Seal` in PSK mode, in place. Refused with `InvalidParameter`
/// for [`Aead::ExportOnly`] before drawing randomness or running the KEM.
#[allow(clippy::too_many_arguments)]
pub fn seal_psk_in_place<R: RandomSource + ?Sized>(
    suite: Suite,
    recipient_public: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    aad: &[u8],
    in_out: &mut [u8],
    tag: &mut [u8; TAG_LEN],
    rng: &mut R,
) -> Result<Enc> {
    let outcome = seal_psk_in_place_unscrubbed(
        suite,
        recipient_public,
        info,
        psk,
        psk_id,
        aad,
        in_out,
        tag,
        rng,
    );
    scrub_stack();
    outcome
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn seal_psk_in_place_unscrubbed<R: RandomSource + ?Sized>(
    suite: Suite,
    recipient_public: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    aad: &[u8],
    in_out: &mut [u8],
    tag: &mut [u8; TAG_LEN],
    rng: &mut R,
) -> Result<Enc> {
    ic_core::module::operational()?;
    ensure!(
        !suite.aead.is_export_only(),
        InvalidParameter,
        "hpke: export-only suite cannot seal or open"
    );
    let mut context = None;
    let enc = setup_sender_mode_unscrubbed(
        Mode::Psk,
        suite,
        recipient_public,
        info,
        psk,
        psk_id,
        rng,
        &mut context,
    )?;
    context
        .as_mut()
        .ok_or(Error::new(ErrorKind::Internal, "hpke-pq: no context"))?
        .seal_in_place(aad, in_out, tag)?;
    Ok(enc)
}

/// Single-shot `Open` in PSK mode, in place.
///
/// Module state, [`Aead::ExportOnly`] (wiping `in_out`), KEM mismatch, and
/// invalid PSK parameters (`psk.len() < 32` or empty `psk_id`) report their
/// parameter error; every message failure (including a wrong PSK or `psk_id`)
/// reports `AuthenticationFailed` and wipes `in_out`.
#[allow(clippy::too_many_arguments)]
pub fn open_psk_in_place(
    suite: Suite,
    recipient: &KeyPair,
    enc: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    aad: &[u8],
    in_out: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<()> {
    ic_core::module::operational()?;
    if suite.aead.is_export_only() {
        in_out.zeroize();
        return Err(Error::new(
            ErrorKind::InvalidParameter,
            "hpke: export-only suite cannot seal or open",
        ));
    }
    verify_psk_inputs(Mode::Psk, psk, psk_id)?;
    ensure!(
        recipient.kem == suite.kem,
        InvalidParameter,
        "hpke-pq: the recipient's key is not for the suite's KEM"
    );
    let outcome =
        open_psk_in_place_unscrubbed(suite, recipient, enc, info, psk, psk_id, aad, in_out, tag);
    scrub_stack();
    outcome.map_err(|_| Error::new(ErrorKind::AuthenticationFailed, "hpke-pq open failed"))
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn open_psk_in_place_unscrubbed(
    suite: Suite,
    recipient: &KeyPair,
    enc: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    aad: &[u8],
    in_out: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<()> {
    let mut context = None;
    setup_receiver_mode_unscrubbed(
        Mode::Psk,
        suite,
        enc,
        recipient,
        info,
        psk,
        psk_id,
        &mut context,
    )?;
    context
        .as_mut()
        .ok_or(Error::new(ErrorKind::Internal, "hpke-pq: no context"))?
        .open_in_place(aad, in_out, tag)
}

/// Single-shot `Seal` in PSK mode: the encapsulated key, and the ciphertext
/// with its tag appended. Refused with `InvalidParameter` for
/// [`Aead::ExportOnly`] before drawing randomness or running the KEM.
#[cfg(feature = "std")]
#[allow(clippy::too_many_arguments)]
pub fn seal_psk<R: RandomSource + ?Sized>(
    suite: Suite,
    recipient_public: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut R,
) -> Result<(Enc, std::vec::Vec<u8>)> {
    ic_core::module::operational()?;
    ensure!(
        !suite.aead.is_export_only(),
        InvalidParameter,
        "hpke: export-only suite cannot seal or open"
    );
    let mut out = std::vec::Vec::with_capacity(plaintext.len() + TAG_LEN);
    out.extend_from_slice(plaintext);
    let mut tag = [0u8; TAG_LEN];
    let enc = seal_psk_in_place(
        suite,
        recipient_public,
        info,
        psk,
        psk_id,
        aad,
        &mut out,
        &mut tag,
        rng,
    )?;
    out.extend_from_slice(&tag);
    Ok((enc, out))
}

/// Single-shot `Open` in PSK mode of a ciphertext with its tag appended.
/// Refused with `InvalidParameter` for [`Aead::ExportOnly`].
#[cfg(feature = "std")]
#[allow(clippy::too_many_arguments)]
pub fn open_psk(
    suite: Suite,
    recipient: &KeyPair,
    enc: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<std::vec::Vec<u8>> {
    ic_core::module::operational()?;
    ensure!(
        !suite.aead.is_export_only(),
        InvalidParameter,
        "hpke: export-only suite cannot seal or open"
    );
    verify_psk_inputs(Mode::Psk, psk, psk_id)?;
    ensure!(
        ciphertext.len() >= TAG_LEN,
        AuthenticationFailed,
        "hpke-pq open failed"
    );
    let (body, tag) = ciphertext.split_at(ciphertext.len() - TAG_LEN);
    let mut tag_bytes = [0u8; TAG_LEN];
    tag_bytes.copy_from_slice(tag);
    let mut out = body.to_vec();
    open_psk_in_place(
        suite, recipient, enc, info, psk, psk_id, aad, &mut out, &tag_bytes,
    )?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Self-tests: each suite's first encryption from the draft's appendix A.

/// The `info` of every vector in the draft's appendix A. Its bytes are the
/// ASCII of a hex string (RFC 9180's "Ode on a Grecian Urn", hex-encoded
/// once more); this is them as the vectors give them.
const KAT_INFO: &[u8] = b"4f6465206f6e2061204772656369616e2055726e";
/// The plaintext of every vector's encryptions, likewise ASCII hex digits.
const KAT_PT: &[u8] = b"4265617574792069732074727574682c20747275746820626561757479";
/// The associated data of the first encryption.
const KAT_AAD: &[u8] = b"Count-0";

/// One suite's known answer: `DeriveKeyPair(ikmR)`, `Encap` under `ikmE`,
/// the key schedule, and the first seal, compared with `ct`; then the
/// receiver opens it.
fn known_answer(
    suite: Suite,
    ikm_r: &[u8],
    ikm_e: &[u8],
    want_ct: &[u8],
    what: &'static str,
) -> Result<()> {
    let mut ikm_r_bytes = [0u8; 64];
    let ikm_r_bytes = &mut ikm_r_bytes[..ikm_r.len() / 2];
    ic_core::codec::hex_decode(ikm_r, ikm_r_bytes)?;
    let mut ikm_e_bytes = [0u8; MAX_RANDOMNESS_LEN];
    let ikm_e_bytes = &mut ikm_e_bytes[..ikm_e.len() / 2];
    ic_core::codec::hex_decode(ikm_e, ikm_e_bytes)?;
    let mut want = [0u8; 58 + TAG_LEN];
    ic_core::codec::hex_decode(want_ct, &mut want)?;

    let recipient = KeyPair::derive(suite.kem, ikm_r_bytes)?;
    let (enc, mut sender) = setup_sender_derand(suite, recipient.public(), KAT_INFO, ikm_e_bytes)?;
    let mut message = [0u8; 58];
    message.copy_from_slice(KAT_PT);
    let mut tag = [0u8; TAG_LEN];
    sender.seal_in_place(KAT_AAD, &mut message, &mut tag)?;
    let sealed =
        ic_core::ct::verify(&want[..58], &message) & ic_core::ct::verify(&want[58..], &tag);
    if !sealed {
        return Err(Error::new(ErrorKind::SelfTestFailed, what));
    }
    let mut receiver = setup_receiver(suite, enc.as_bytes(), &recipient, KAT_INFO)?;
    receiver.open_in_place(KAT_AAD, &mut message, &tag)?;
    ensure!(
        ic_core::ct::verify(KAT_PT, &message),
        SelfTestFailed,
        "hpke-pq: opened plaintext differs"
    );
    Ok(())
}

/// HPKE with MLKEM1024-P384, HKDF-SHA384 and AES-256-GCM ([`Suite::CNSA`]):
/// the name in the ontology (`hpke-mlkem1024-p384`) and the type its
/// known-answer test runs on.
#[derive(Debug, Clone, Copy)]
pub struct HpkeMlKem1024P384;

impl Algorithm for HpkeMlKem1024P384 {
    const ID: &'static str = "hpke-mlkem1024-p384";
    const NAME: &'static str = "HPKE (MLKEM1024-P384, base mode)";
}

impl SelfTest for HpkeMlKem1024P384 {
    /// draft-ietf-hpke-pq-05 appendix A.6, the first encryption, through
    /// `DeriveKeyPair`, encapsulation, the key schedule and AES-256-GCM, and
    /// back through decapsulation.
    fn self_test() -> Result<()> {
        known_answer(
            Suite::CNSA,
            b"14c036a5e3c4af452baccdcd62cf818f250607076c299636e5c8074b3c757df1",
            b"a2aa5d3e682abee327d4d258e47fdf9b987efc96a15e1f11fd81413206d1ae2a\
              b11e0d808cb65a680cf32b00eed796e02d149f3454974db3e1751cf2fc1916e0\
              d887c307c18b28645809760d00d6191a",
            b"1af5c6176d191f913bb9a39ae6af2c5847d5effca2d794242de5464ef287bfd6\
              d5f6735bab1b42b3d29a6b131a91b180b04dbf6afc395bdc35f2b8558db9c62c\
              e54c81872b42d222459a",
            "hpke-mlkem1024-p384: sealed ciphertext differs from draft-ietf-hpke-pq-05 A.6",
        )
    }
}

/// HPKE with ML-KEM-1024 alone, HKDF-SHA384 and AES-256-GCM: the name in the
/// ontology (`hpke-ml-kem-1024`) and the type its known-answer test runs on.
#[derive(Debug, Clone, Copy)]
pub struct HpkeMlKem1024;

impl Algorithm for HpkeMlKem1024 {
    const ID: &'static str = "hpke-ml-kem-1024";
    const NAME: &'static str = "HPKE (ML-KEM-1024, base mode)";
}

impl SelfTest for HpkeMlKem1024 {
    /// draft-ietf-hpke-pq-05 appendix A.3, the first encryption.
    fn self_test() -> Result<()> {
        known_answer(
            Suite::new(PqKem::MlKem1024, Kdf::Sha384, Aead::Aes256Gcm),
            b"d6688a981deeff1d1273426af8a44aab877c50b6e8ac74b11e01a5960d97c03b\
              ffd9634894d255c424c80c74e0930b85b9f4c60e22a3efb09f4bad4749be427b",
            b"54e68c4d0f72b94d956acf637c23570e505db5c08c0068bd136cacbc7dedda89",
            b"9d16979cb9ac997886c0ec51ed2c049d7ec53b369467026157ef061af23695b9\
              96e1893afd2173c310546859e82eea9c16e0a1363bc994f2ff708e5d60089c1b\
              233f38ce6a7fbd176744",
            "hpke-ml-kem-1024: sealed ciphertext differs from draft-ietf-hpke-pq-05 A.3",
        )
    }
}

/// HPKE with X-Wing, HKDF-SHA256 and ChaCha20-Poly1305: the name in the
/// ontology (`hpke-x-wing`) and the type its known-answer test runs on.
#[derive(Debug, Clone, Copy)]
pub struct HpkeXWing;

impl Algorithm for HpkeXWing {
    const ID: &'static str = "hpke-x-wing";
    const NAME: &'static str = "HPKE (X-Wing, base mode)";
}

impl SelfTest for HpkeXWing {
    /// draft-ietf-hpke-pq-05 appendix A.5 (HKDF-SHA256, ChaCha20-Poly1305) and
    /// appendix A.12 (SHAKE256, ChaCha20-Poly1305), the first encryption of
    /// each.
    fn self_test() -> Result<()> {
        known_answer(
            Suite::new(PqKem::XWing, Kdf::Sha256, Aead::ChaCha20Poly1305),
            b"c8575d137deab99ac98fb0873048c83c3a1f47ef5b409f609c0ca652f58c83e0",
            b"c82228383c9fb887f7d8b332c28262024eda5b6b0ecd2325fe662daffc0594fa\
              d4990e7c8d13812137d06ba7017453de675ab0388d418853617f3ca58cc5daf3",
            b"a4ab74475a498ed725f685421f67c09a4783fe76f67bd251e1e73db8eb1452df\
              ad4df3c6453f7edecc7bb055dde561e2efd54d73a3d4f1f2f02eac90ba1e9b84\
              ded66d43aee6393524db",
            "hpke-x-wing: sealed ciphertext differs from draft-ietf-hpke-pq-05 A.5",
        )?;
        known_answer(
            Suite::new(PqKem::XWing, Kdf::Shake256, Aead::ChaCha20Poly1305),
            b"cc6ca9078b703031842f60acb018a310030a04cd8046751c671ad247b79d35bb",
            b"ac9639cf4581ac270569ed0fd1f4ab0feb59db2956c91c38fd1744768102f69d\
              29ad8d4e9fda6043676fa808d148fd448397fce724141dd9b8e9827d274a9fa5",
            b"b6fc2a492f5c22a6ce272b8cec7bb643f3ce657fbd58eff2d689666bd7c67fd1\
              fc9d8626b56be90dba0277a794220f8cbce54dfcfa07572c7c88266a9608ea25\
              7a8fbbebacd960d7804e",
            "hpke-x-wing: sealed ciphertext differs from draft-ietf-hpke-pq-05 A.12",
        )
    }
}

/// HPKE with MLKEM768-P256, HKDF-SHA256 and AES-128-GCM: the name in the
/// ontology (`hpke-mlkem768-p256`) and the type its known-answer test runs on.
#[derive(Debug, Clone, Copy)]
pub struct HpkeMlKem768P256;

impl Algorithm for HpkeMlKem768P256 {
    const ID: &'static str = "hpke-mlkem768-p256";
    const NAME: &'static str = "HPKE (MLKEM768-P256, base mode)";
}

impl SelfTest for HpkeMlKem768P256 {
    /// draft-ietf-hpke-pq-05 appendix A.4 (HKDF-SHA256, AES-128-GCM) and
    /// appendix A.11 (SHAKE128, AES-256-GCM), the first encryption of each.
    fn self_test() -> Result<()> {
        known_answer(
            Suite::new(PqKem::MlKem768P256, Kdf::Sha256, Aead::Aes128Gcm),
            b"3bf888035cc5f48fa476c2ccdb73a5482e97a0d0578fa710b1e393ca9716b6f0",
            b"60bb82b558667cd90fdaa6dad511b68ecc36c74aaba659838978c2f1f6e9194f\
              e391cdcd5aaf218bd2132ee45652de419faeff24b210dcdefd78db2f4d80757d\
              c026148067910f470240b079c36f31463f43a33962585e1a84f6230384071be6\
              9eac96ecf1ff4b4b4be510631406690c62c037d7ab2623ae4980c5885284d8b6\
              10e446eb79b5b6ecbc914ed3b924db036e8604569bec37093231d13bf31eb9df",
            b"c55b375ecf13081a2448aefca58ca81ba771e04bc7299f9152aded351c76ac05\
              cdc985a1609335f1399855f528adb21f48dfcc841fd7ef1c38bc64d9bdcd9c18\
              c68d6d7a6c247429677d",
            "hpke-mlkem768-p256: sealed ciphertext differs from draft-ietf-hpke-pq-05 A.4",
        )?;
        known_answer(
            Suite::new(PqKem::MlKem768P256, Kdf::Shake128, Aead::Aes256Gcm),
            b"2a881bc073b87cca19d9ef6992ae689d4c58b047c274b40784ec291734d7697f",
            b"67840d6911546d7784d58166c17a43c7a19c5866cc6db1b0c61f509ba0315927\
              e87cee3ed5836432af0ff3721e87baacf57de68411ba96b8d53d0bc6bf44abc2\
              8d6daab4b0c2452f8a8e25ba5d28bc734191c29a686c65d852c941dac3764cb4\
              4b7cdeecab2398339831370b9c3b2354e52385f93b09a46a6cb7fe80d94edf12\
              f8ba4906884c5e007212edc9a26837a1d6a5e8b18f41453cfd88d2ddbba6e1be",
            b"94b83d53eea6d673f998c65f4810c8401818bd5e9e86d24b77294ebed80e3c2a\
              31451c6ce6b09bb316f04dcc6d24d099812917f5f9f57b70f0f5adb7577088e4\
              db256f5bb78d887a4d14",
            "hpke-mlkem768-p256: sealed ciphertext differs from draft-ietf-hpke-pq-05 A.11",
        )
    }
}

/// HPKE with ML-KEM-768 alone, HKDF-SHA256 and AES-128-GCM: the name in the
/// ontology (`hpke-ml-kem-768`) and the type its known-answer test runs on.
#[derive(Debug, Clone, Copy)]
pub struct HpkeMlKem768;

impl Algorithm for HpkeMlKem768 {
    const ID: &'static str = "hpke-ml-kem-768";
    const NAME: &'static str = "HPKE (ML-KEM-768, base mode)";
}

impl SelfTest for HpkeMlKem768 {
    /// draft-ietf-hpke-pq-05 appendix A.2, the first encryption.
    fn self_test() -> Result<()> {
        known_answer(
            Suite::new(PqKem::MlKem768, Kdf::Sha256, Aead::Aes128Gcm),
            b"a60b35f174ce9ac7a4ff5b9f81e38125b03506ecbd56a3a55c31ece0f5907052\
              0729773a61a499d5137daaef824b493848b6e4dd332a815ff19aa9f58a381eb8",
            b"9b933cd9c9421cd58db0c5f6cea53eedbd7fae056ff95d688d8ed9a58177e76b",
            b"4b7dd443eecc37d978fb2e41808d8b3025e0afdefb57b96be0b2ee1c1e437a6a\
              676e379812eac544f55e463d07b20cbe88225ba97736c48ba39bdd96bcd783b4\
              3a67eedb77bcd612820b",
            "hpke-ml-kem-768: sealed ciphertext differs from draft-ietf-hpke-pq-05 A.2",
        )
    }
}

/// HPKE with ML-KEM-512 alone, HKDF-SHA256 and AES-128-GCM: the name in the
/// ontology (`hpke-ml-kem-512`) and the type its known-answer test runs on.
#[derive(Debug, Clone, Copy)]
pub struct HpkeMlKem512;

impl Algorithm for HpkeMlKem512 {
    const ID: &'static str = "hpke-ml-kem-512";
    const NAME: &'static str = "HPKE (ML-KEM-512, base mode)";
}

impl SelfTest for HpkeMlKem512 {
    /// draft-ietf-hpke-pq-05 appendix A.1, the first encryption.
    fn self_test() -> Result<()> {
        known_answer(
            Suite::new(PqKem::MlKem512, Kdf::Sha256, Aead::Aes128Gcm),
            b"53c72362cd4c0d3c04fb963bb2d8fa3b61be2a83befb53883892f68d1e6af3ee\
              2ab07a445a87cd505fe27f3434e35c8ad26e6452b51f24e5c9d3d174b326fb0e",
            b"a4f31f1285babd975087bad56c61ce3947c2f537d4256e184f5657f8ba4c7668",
            b"c80cc04803277f688c29c5c0a9f222f1977c7bfc5cc5e66ff4210c5bc315ceb3\
              47135531581a411dc61bb35059a781fbf8c52e9539c1e55bef647086ea64a7cf\
              3e5d6c4211f38f747276",
            "hpke-ml-kem-512: sealed ciphertext differs from draft-ietf-hpke-pq-05 A.1",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_self_tests_pass() {
        HpkeMlKem1024P384::self_test().unwrap();
        HpkeMlKem768P256::self_test().unwrap();
        HpkeMlKem1024::self_test().unwrap();
        HpkeMlKem768::self_test().unwrap();
        HpkeMlKem512::self_test().unwrap();
        HpkeXWing::self_test().unwrap();
    }

    #[test]
    fn kem_identifiers_and_lengths_are_the_drafts() {
        for (kem, id, nsk, npk, nenc, nrand) in [
            (PqKem::MlKem1024P384, 0x0051, 32, 1665, 1665, 80),
            (PqKem::MlKem768P256, 0x0050, 32, 1249, 1153, 160),
            (PqKem::MlKem1024, 0x0042, 64, 1568, 1568, 32),
            (PqKem::MlKem768, 0x0041, 64, 1184, 1088, 32),
            (PqKem::MlKem512, 0x0040, 64, 800, 768, 32),
            (PqKem::XWing, 0x647A, 32, 1216, 1120, 64),
        ] {
            assert_eq!(kem.id(), id);
            assert_eq!(PqKem::from_id(id), Some(kem));
            assert_eq!(kem.private_key_len(), nsk, "{kem:?}");
            assert_eq!(kem.public_key_len(), npk, "{kem:?}");
            assert_eq!(kem.enc_len(), nenc, "{kem:?}");
            assert_eq!(kem.randomness_len(), nrand, "{kem:?}");
            assert!(npk <= MAX_PUBLIC_KEY_LEN && nenc <= MAX_ENC_LEN);
            assert!(nsk <= MAX_PRIVATE_KEY_LEN && nrand <= MAX_RANDOMNESS_LEN);
        }
        for id in [0x0000, 0x0043, 0x0052, 0x0020, 0x0011, 0xFFFF] {
            assert_eq!(PqKem::from_id(id), None, "{id:#06x}");
        }
        assert_eq!(Kdf::from_id(0x0001), Some(Kdf::Sha256));
        assert_eq!(Kdf::from_id(0x0002), Some(Kdf::Sha384));
        assert_eq!(Kdf::from_id(0x0003), Some(Kdf::Sha512));
        assert_eq!(Kdf::from_id(0x0010), Some(Kdf::Shake128));
        assert_eq!(Kdf::from_id(0x0011), Some(Kdf::Shake256));
        for id in [0x0000, 0x0004, 0x0012, 0x0013] {
            assert_eq!(Kdf::from_id(id), None, "{id:#06x}");
        }
        for (kdf, id, nh, one_stage, max_exp) in [
            (Kdf::Sha256, 0x0001, 32, false, 255 * 32),
            (Kdf::Sha384, 0x0002, 48, false, 255 * 48),
            (Kdf::Sha512, 0x0003, 64, false, 255 * 64),
            (Kdf::Shake128, 0x0010, 32, true, u16::MAX as usize),
            (Kdf::Shake256, 0x0011, 64, true, u16::MAX as usize),
        ] {
            assert_eq!(kdf.id(), id);
            assert_eq!(kdf.nh(), nh);
            assert_eq!(kdf.is_one_stage(), one_stage);
            assert_eq!(kdf.max_export_len(), max_exp);
        }
        assert_eq!(
            Suite::CNSA.suite_id(),
            *b"HPKE\x00\x51\x00\x02\x00\x02",
            "MLKEM1024-P384, HKDF-SHA384, AES-256-GCM"
        );
    }

    /// LabeledDerive's encoding, against the definition written out by hand:
    /// the label's length and `L` each two bytes, big-endian, in that place,
    /// for both SHAKE128 and SHAKE256, including multi-part `ikm` and `context`.
    #[test]
    fn labeled_derive_is_the_definition() {
        use ic_core::traits::internal::Xof;
        use ic_hash::{Shake128, Shake256};

        let mut msg = std::vec::Vec::new();
        msg.extend_from_slice(b"ikm1ikm2");
        msg.extend_from_slice(b"HPKE-v1");
        msg.extend_from_slice(b"KEM\x00\x51");
        msg.extend_from_slice(&[0, 5]);
        msg.extend_from_slice(b"label");
        msg.extend_from_slice(&[0, 40]);
        msg.extend_from_slice(b"ctx1ctx2");

        let mut by_hand_128 = [0u8; 40];
        let mut x128 = Shake128::default();
        <Shake128 as Xof>::update(&mut x128, &msg);
        x128.finalize_xof(&mut by_hand_128);
        let mut got_128 = [0u8; 40];
        labeled_derive(
            Kdf::Shake128,
            b"KEM\x00\x51",
            &[b"ikm1", b"ikm2"],
            b"label",
            &[b"ctx1", b"ctx2"],
            &mut got_128,
        )
        .unwrap();
        assert_eq!(got_128, by_hand_128);

        let mut by_hand_256 = [0u8; 40];
        let mut x256 = Shake256::default();
        <Shake256 as Xof>::update(&mut x256, &msg);
        x256.finalize_xof(&mut by_hand_256);
        let mut got_256 = [0u8; 40];
        labeled_derive(
            Kdf::Shake256,
            b"KEM\x00\x51",
            &[b"ikm1", b"ikm2"],
            b"label",
            &[b"ctx1", b"ctx2"],
            &mut got_256,
        )
        .unwrap();
        assert_eq!(got_256, by_hand_256);
    }

    /// The key schedule's intermediate values, which `tests/hpke_pq.rs` can
    /// pin only through the ciphertexts and exports: `base_nonce` and
    /// `exporter_secret` on both sides, and the KEM's shared secret on the
    /// receiver's, read directly against the draft's vectors.
    #[test]
    fn the_key_schedule_values_are_the_vectors() {
        let text = include_str!("../tests/data/hpke-pq-05-vectors.json");
        let json = ic_json::parse(text).unwrap();
        let hex = |v: &ic_json::Json, k: &str| {
            let s = v.get(k).and_then(|x| x.as_str()).unwrap();
            let mut out = std::vec![0u8; s.len() / 2];
            ic_core::codec::hex_decode(s.as_bytes(), &mut out).unwrap();
            out
        };
        let mut checked = 0;
        for v in json.as_array().unwrap() {
            let id = |k: &str| v.get(k).and_then(|x| x.as_i64()).unwrap() as u16;
            let (Some(kem), Some(kdf), Some(aead)) = (
                PqKem::from_id(id("kem_id")),
                Kdf::from_id(id("kdf_id")),
                Aead::from_id(id("aead_id")),
            ) else {
                continue;
            };
            let suite = Suite::new(kem, kdf, aead);
            let key = KeyPair::derive(kem, &hex(v, "ikmR")).unwrap();
            let info = hex(v, "info");
            let (enc, sender) =
                setup_sender_derand(suite, key.public(), &info, &hex(v, "ikmE")).unwrap();
            let receiver = setup_receiver(suite, enc.as_bytes(), &key, &info).unwrap();
            for ctx in [&sender, &receiver] {
                assert_eq!(ctx.base_nonce.get().as_slice(), hex(v, "base_nonce"));
                assert_eq!(
                    &ctx.exporter_secret.get()[..kdf.nh()],
                    hex(v, "exporter_secret").as_slice()
                );
            }
            let mut shared = [0u8; SHARED_SECRET_LEN];
            decap(&key, enc.as_bytes(), &mut shared).unwrap();
            assert_eq!(shared.as_slice(), hex(v, "shared_secret"));
            checked += 1;
        }
        assert_eq!(checked, 8, "A.1 through A.6, A.11, A.12");
    }
}
