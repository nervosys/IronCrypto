//! HPKE with DHKEM(P-256, HKDF-SHA256) and HKDF-SHA256: KEM `0x0010`, KDF
//! `0x0001`, in Base, PSK, Auth and AuthPSK modes.
//!
//! The suite for a recipient whose private key is held in hardware that does
//! only P-256 -- the iOS Secure Enclave, most Android StrongBox parts, a
//! PKCS#11 token -- through [`crate::setup_receiver_with`] and
//! [`crate::DhPrivate`]. With AES-128-GCM it is RFC 9180 appendix A.3's
//! suite, and the HPKE of MLS's `MLS_128_DHKEMP256_AES128GCM_SHA256_P256`,
//! RFC 9420 cipher suite 2. The [`Context`] it sets up is the same type the
//! other suites use.
//!
//! ```
//! # fn main() -> ic_core::Result<()> {
//! use ic_hpke::{p256, Aead};
//! let mut rng = ic_drbg::Rng::from_os()?;
//! let recipient = p256::KeyPair::generate(&mut rng)?;
//! let (enc, mut tx) = p256::setup_sender(recipient.public(), b"app/v1", Aead::Aes128Gcm, &mut rng)?;
//! let mut rx = p256::setup_receiver(&enc, &recipient, b"app/v1", Aead::Aes128Gcm)?;
//!
//! let mut message = *b"hello";
//! let mut tag = [0u8; ic_hpke::TAG_LEN];
//! tx.seal_in_place(b"header", &mut message, &mut tag)?;
//! rx.open_in_place(b"header", &mut message, &tag)?;
//! assert_eq!(&message, b"hello");
//! # Ok(())
//! # }
//! ```
//!
//! # Keys
//!
//! Public keys and encapsulations are SEC1 uncompressed points, `0x04 || X ||
//! Y`, 65 bytes, as RFC 9180 section 7.1.1 serializes them; a compressed point
//! is refused. Every peer key is checked to be on the curve and not the
//! identity before it is used, which is the validation section 7.1.4 requires
//! of the NIST curves. Private keys are 32-byte big-endian scalars in
//! `[1, n - 1]`.
//!
//! # FIPS
//!
//! Every primitive here is an approved one -- ECDH over P-256 (SP 800-56A),
//! HMAC-SHA256, AES-GCM (SP 800-38D) -- but HPKE as a whole is not an approved
//! scheme, and its key derivation is not SP 800-56C's as written: DHKEM's
//! extraction runs HMAC over `"HPKE-v1" || suite_id || label || Z`, where
//! SP 800-56C's two-step KDF extracts from `Z` alone. The ontology records it
//! as not approved for that reason, as it does the P-384 suite.
//!
//! # Verification
//!
//! Published vectors: `testvectors/hpke-p256.json` is the CFRG's
//! test-vectors.json for this suite in base mode -- AES-128-GCM, AES-256-GCM
//! and ChaCha20-Poly1305, every encryption and export -- transcribed by
//! `scripts/gen_hpke_p256_vectors.py`, which first compares the AES-128-GCM
//! and ChaCha20-Poly1305 cases with RFC 9180 appendices A.3.1 and A.5.1.

use crate::{
    dhkem_auth_extract_and_expand, dhkem_extract_and_expand, kem_suite_id, key_schedule,
    key_schedule_mode, labeled_expand, labeled_extract, verify_psk_inputs, Aead, Context, Kdf,
    Mode,
};
use ic_core::traits::{Algorithm, KeyAgreement, RandomSource, SelfTest};
use ic_core::{ensure, ErrorKind, Result, Zeroizing};
use ic_ec::p256::EcdhP256;

/// `DHKEM(P-256, HKDF-SHA256)`, RFC 9180 section 7.1.
pub const KEM_ID: u16 = 0x0010;
/// `HKDF-SHA256`, RFC 9180 section 7.2: the key schedule's KDF in this suite.
pub const KDF_ID: u16 = 0x0001;
/// Length of an encapsulated key, `Nenc`.
pub const ENC_LEN: usize = 65;
/// Length of a public key, `Npk`.
pub const PUBLIC_KEY_LEN: usize = 65;
/// Length of a private key, `Nsk`.
pub const PRIVATE_KEY_LEN: usize = 32;
/// Length of the KEM's shared secret, `Nsecret`.
pub const SHARED_SECRET_LEN: usize = 32;
/// The longest export: `255 * Nh`.
pub const MAX_EXPORT_LEN: usize = 255 * 32;
/// Length of the raw Diffie-Hellman output, `Ndh`: the x-coordinate.
pub const DH_LEN: usize = 32;

const KDF: Kdf = Kdf::Sha256;

/// The suite, for the ontology and the self-test table.
pub struct HpkeP256;

impl Algorithm for HpkeP256 {
    const ID: &'static str = "hpke-p256-sha256";
    const NAME: &'static str = "HPKE (DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, base mode)";
}

/// A P-256 key pair: a recipient's long-lived key, or a sender's ephemeral.
pub struct KeyPair {
    private: Zeroizing<[u8; PRIVATE_KEY_LEN]>,
    public: [u8; PUBLIC_KEY_LEN],
}

impl core::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeyPair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl KeyPair {
    /// A fresh key pair, `GenerateKeyPair`: a uniformly random scalar in
    /// `[1, n - 1]`, by drawing 32 bytes until they are one.
    ///
    /// A draw is out of range with probability about `2^-32` -- P-256's order
    /// is `2^256 - 2^224` and a little more -- so the loop is for correctness;
    /// 64 draws all out of range has probability about `2^-2048`.
    ///
    /// The pair is given a pairwise consistency test before it is returned,
    /// and withheld with `SelfTestFailed` if it fails -- which also puts the
    /// module into its error state.
    pub fn generate<R: RandomSource + ?Sized>(rng: &mut R) -> Result<Self> {
        ic_core::module::operational()?;
        let key = Self::generate_untested(rng)?;
        // A failure means this module disagrees with itself, so it ends the
        // module and not only this call.
        ic_core::module::conditional_self_test(key.pairwise_consistency())?;
        Ok(key)
    }

    /// The pairwise consistency test for a generated key pair: the public key
    /// is computed from the private key a second time and must be the one
    /// the pair holds.
    ///
    /// For a key-agreement key that recomputation is the test: there is no
    /// second operation, as a signature has verification, to apply in turn.
    /// It cannot catch a wrong scalar multiplication that is wrong the same
    /// way twice -- the known-answer tests are for that -- and does catch a
    /// fault between the first computation and the key's first use.
    fn pairwise_consistency(&self) -> Result<()> {
        let mut again = [0u8; PUBLIC_KEY_LEN];
        EcdhP256::public_key(self.private.get(), &mut again)?;
        ensure!(
            ic_core::ct::verify(&again, &self.public),
            SelfTestFailed,
            "hpke key pair failed its pairwise consistency test; the key is withheld"
        );
        Ok(())
    }

    /// [`generate`](Self::generate) without the pairwise consistency test,
    /// for the ephemeral key of [`setup_sender`]. That key is used once, in
    /// the two scalar multiplications that follow, and testing it would add
    /// a third to every message sent.
    fn generate_untested<R: RandomSource + ?Sized>(rng: &mut R) -> Result<Self> {
        let mut private = Zeroizing::new([0u8; PRIVATE_KEY_LEN]);
        for _ in 0..64 {
            rng.fill(private.get_mut())?;
            match Self::from_private(private.get()) {
                Err(e) if e.kind() == ErrorKind::InvalidParameter => continue,
                other => return other,
            }
        }
        Err(ic_core::err!(
            EntropyFailure,
            "hpke p-256: 64 draws all out of range"
        ))
    }

    /// The key pair for a 32-byte private scalar, `DeserializePrivateKey`.
    ///
    /// Refuses a scalar of 0 or at least the group order with
    /// `InvalidParameter`, and any other length with `InvalidLength`.
    pub fn from_private(private: &[u8]) -> Result<Self> {
        ic_core::module::operational()?;
        ensure!(
            private.len() == PRIVATE_KEY_LEN,
            InvalidLength,
            "hpke p-256 private key must be 32 bytes"
        );
        let mut key = Self {
            private: Zeroizing::new([0u8; PRIVATE_KEY_LEN]),
            public: [0u8; PUBLIC_KEY_LEN],
        };
        key.private.get_mut().copy_from_slice(private);
        EcdhP256::public_key(private, &mut key.public)?;
        Ok(key)
    }

    /// The key pair derived from `ikm`: RFC 9180 section 7.1.3's
    /// `DeriveKeyPair` for the NIST curves.
    ///
    /// `dkp_prk = LabeledExtract("", "dkp_prk", ikm)`; then for `counter` from
    /// 0, `LabeledExpand(dkp_prk, "candidate", counter, 32)` until the
    /// candidate is a valid scalar. P-256's bitmask is `0xFF`, so nothing is
    /// masked. Deterministic, which is what MLS's TreeKEM needs. `ikm` must
    /// carry at least `Nsk` bytes of entropy, so shorter input is refused with
    /// `InvalidLength`.
    pub fn derive(ikm: &[u8]) -> Result<Self> {
        ic_core::module::operational()?;
        ensure!(
            ikm.len() >= PRIVATE_KEY_LEN,
            InvalidLength,
            "hpke p-256 DeriveKeyPair needs at least 32 bytes of ikm"
        );
        let kem = kem_suite_id(KEM_ID);
        let mut dkp_prk = Zeroizing::new([0u8; 32]);
        labeled_extract(KDF, &kem, b"", b"dkp_prk", &[ikm], dkp_prk.get_mut())?;
        derive_from_candidates(|counter, candidate| {
            labeled_expand(
                KDF,
                &kem,
                dkp_prk.get(),
                b"candidate",
                &[&[counter]],
                candidate,
            )
        })
    }

    /// The public key, `SerializePublicKey`: SEC1 uncompressed.
    pub fn public(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.public
    }
}

/// The rejection loop of `DeriveKeyPair`, over a candidate source.
///
/// Separate so that the loop can be tested with candidates that are out of
/// range, which the real source produces with probability about `2^-32`.
fn derive_from_candidates(
    mut candidate: impl FnMut(u8, &mut [u8]) -> Result<()>,
) -> Result<KeyPair> {
    let mut sk = Zeroizing::new([0u8; PRIVATE_KEY_LEN]);
    for counter in 0..=255u8 {
        candidate(counter, sk.get_mut())?;
        // P-256's bitmask is 0xFF: the whole first byte is kept.
        match KeyPair::from_private(sk.get()) {
            Err(e) if e.kind() == ErrorKind::InvalidParameter => continue,
            other => return other,
        }
    }
    Err(ic_core::err!(
        InvalidParameter,
        "hpke p-256 DeriveKeyPair: no valid candidate in 256"
    ))
}

/// `DeserializePublicKey`: 65 bytes, uncompressed. The curve check is
/// ECDH's, when the key is used.
///
/// ECDH's SEC1 decoder also refuses compressed and hybrid forms, so the form
/// byte is checked twice; removing this check leaves the tests passing, which
/// was confirmed. It stays so that this layer states RFC 9180's rule rather
/// than relying on what another crate's decoder happens to accept.
fn check_public(pk: &[u8], what: &'static str) -> Result<()> {
    if pk.len() != PUBLIC_KEY_LEN {
        return Err(ic_core::Error::new(ErrorKind::InvalidLength, what));
    }
    if pk[0] != 0x04 {
        return Err(ic_core::Error::new(ErrorKind::InvalidParameter, what));
    }
    Ok(())
}

/// Set up a sender's context to `recipient_public`, with a fresh ephemeral
/// key. Returns the encapsulated key, which the recipient needs, and the
/// context. `SetupBaseS` in RFC 9180.
pub fn setup_sender<R: RandomSource + ?Sized>(
    recipient_public: &[u8],
    info: &[u8],
    aead: Aead,
    rng: &mut R,
) -> Result<([u8; ENC_LEN], Context)> {
    ic_core::module::operational()?;
    let ephemeral = KeyPair::generate_untested(rng)?;
    setup_sender_with_ephemeral(recipient_public, info, aead, &ephemeral)
}

/// [`setup_sender`] with the ephemeral key given rather than generated.
///
/// For replaying test vectors, whose ephemeral keys are fixed. An ephemeral
/// key used twice gives two messages the same shared secret, so anything else
/// should call [`setup_sender`].
pub fn setup_sender_with_ephemeral(
    recipient_public: &[u8],
    info: &[u8],
    aead: Aead,
    ephemeral: &KeyPair,
) -> Result<([u8; ENC_LEN], Context)> {
    ic_core::module::operational()?;
    check_public(
        recipient_public,
        "hpke p-256 public key must be 65 bytes, uncompressed",
    )?;
    let mut dh = Zeroizing::new([0u8; DH_LEN]);
    EcdhP256::agree(ephemeral.private.get(), recipient_public, dh.get_mut())?;
    let enc = ephemeral.public;
    let mut shared_secret = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
    dhkem_extract_and_expand(
        KEM_ID,
        KDF,
        dh.get(),
        &enc,
        recipient_public,
        shared_secret.get_mut(),
    )?;
    let context = key_schedule(KEM_ID, KDF, aead, shared_secret.get(), info)?;
    Ok((enc, context))
}

/// Set up a sender's context to `recipient_public` in PSK mode (`SetupPSKS`),
/// with a fresh ephemeral key. `psk` must be at least [`crate::MIN_PSK_LEN`]
/// bytes and `psk_id` non-empty.
pub fn setup_sender_psk<R: RandomSource + ?Sized>(
    recipient_public: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    aead: Aead,
    rng: &mut R,
) -> Result<([u8; ENC_LEN], Context)> {
    ic_core::module::operational()?;
    verify_psk_inputs(Mode::Psk, psk, psk_id)?;
    let ephemeral = KeyPair::generate_untested(rng)?;
    setup_sender_psk_with_ephemeral(recipient_public, info, psk, psk_id, aead, &ephemeral)
}

/// [`setup_sender_psk`] with a caller-supplied ephemeral key (for test vectors).
pub fn setup_sender_psk_with_ephemeral(
    recipient_public: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    aead: Aead,
    ephemeral: &KeyPair,
) -> Result<([u8; ENC_LEN], Context)> {
    ic_core::module::operational()?;
    verify_psk_inputs(Mode::Psk, psk, psk_id)?;
    check_public(
        recipient_public,
        "hpke p-256 public key must be 65 bytes, uncompressed",
    )?;
    let mut dh = Zeroizing::new([0u8; DH_LEN]);
    EcdhP256::agree(ephemeral.private.get(), recipient_public, dh.get_mut())?;
    let enc = ephemeral.public;
    let mut shared_secret = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
    dhkem_extract_and_expand(
        KEM_ID,
        KDF,
        dh.get(),
        &enc,
        recipient_public,
        shared_secret.get_mut(),
    )?;
    let context = key_schedule_mode(
        Mode::Psk,
        KEM_ID,
        KDF,
        aead,
        shared_secret.get(),
        info,
        psk,
        psk_id,
    )?;
    Ok((enc, context))
}

/// Set up a sender's context to `recipient_public` in Auth mode (`SetupAuthS`),
/// authenticating the sender with `sender`, using a fresh ephemeral key.
pub fn setup_sender_auth<R: RandomSource + ?Sized>(
    recipient_public: &[u8],
    info: &[u8],
    sender: &KeyPair,
    aead: Aead,
    rng: &mut R,
) -> Result<([u8; ENC_LEN], Context)> {
    ic_core::module::operational()?;
    let ephemeral = KeyPair::generate_untested(rng)?;
    setup_sender_auth_with_ephemeral(recipient_public, info, sender, aead, &ephemeral)
}

/// [`setup_sender_auth`] with a caller-supplied ephemeral key (for test vectors).
pub fn setup_sender_auth_with_ephemeral(
    recipient_public: &[u8],
    info: &[u8],
    sender: &KeyPair,
    aead: Aead,
    ephemeral: &KeyPair,
) -> Result<([u8; ENC_LEN], Context)> {
    setup_sender_auth_mode_with_ephemeral(
        Mode::Auth,
        recipient_public,
        info,
        b"",
        b"",
        sender,
        aead,
        ephemeral,
    )
}

/// Set up a sender's context to `recipient_public` in AuthPSK mode
/// (`SetupAuthPSKS`), authenticating with both `sender` and `psk`/`psk_id`,
/// using a fresh ephemeral key.
pub fn setup_sender_auth_psk<R: RandomSource + ?Sized>(
    recipient_public: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    sender: &KeyPair,
    aead: Aead,
    rng: &mut R,
) -> Result<([u8; ENC_LEN], Context)> {
    ic_core::module::operational()?;
    verify_psk_inputs(Mode::AuthPsk, psk, psk_id)?;
    let ephemeral = KeyPair::generate_untested(rng)?;
    setup_sender_auth_psk_with_ephemeral(
        recipient_public,
        info,
        psk,
        psk_id,
        sender,
        aead,
        &ephemeral,
    )
}

/// [`setup_sender_auth_psk`] with a caller-supplied ephemeral key (for test vectors).
pub fn setup_sender_auth_psk_with_ephemeral(
    recipient_public: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    sender: &KeyPair,
    aead: Aead,
    ephemeral: &KeyPair,
) -> Result<([u8; ENC_LEN], Context)> {
    setup_sender_auth_mode_with_ephemeral(
        Mode::AuthPsk,
        recipient_public,
        info,
        psk,
        psk_id,
        sender,
        aead,
        ephemeral,
    )
}

#[allow(clippy::too_many_arguments)]
fn setup_sender_auth_mode_with_ephemeral(
    mode: Mode,
    recipient_public: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    sender: &KeyPair,
    aead: Aead,
    ephemeral: &KeyPair,
) -> Result<([u8; ENC_LEN], Context)> {
    ic_core::module::operational()?;
    verify_psk_inputs(mode, psk, psk_id)?;
    check_public(
        recipient_public,
        "hpke p-256 public key must be 65 bytes, uncompressed",
    )?;
    let mut dh_e = Zeroizing::new([0u8; DH_LEN]);
    let mut dh_s = Zeroizing::new([0u8; DH_LEN]);
    EcdhP256::agree(ephemeral.private.get(), recipient_public, dh_e.get_mut())?;
    EcdhP256::agree(sender.private.get(), recipient_public, dh_s.get_mut())?;
    let enc = ephemeral.public;
    let mut shared_secret = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
    dhkem_auth_extract_and_expand(
        KEM_ID,
        KDF,
        dh_e.get(),
        dh_s.get(),
        &enc,
        recipient_public,
        sender.public(),
        shared_secret.get_mut(),
    )?;
    let context = key_schedule_mode(
        mode,
        KEM_ID,
        KDF,
        aead,
        shared_secret.get(),
        info,
        psk,
        psk_id,
    )?;
    Ok((enc, context))
}

/// Set up a recipient's context from the sender's encapsulated key.
/// `SetupBaseR` in RFC 9180.
///
/// [`crate::setup_receiver_with`] with this key pair as the private key: the
/// in-memory key and a hardware-held one take the same path.
pub fn setup_receiver(enc: &[u8], recipient: &KeyPair, info: &[u8], aead: Aead) -> Result<Context> {
    crate::setup_receiver_with(enc, recipient, info, aead)
}

/// Set up a recipient's context in PSK mode (`SetupPSKR`).
pub fn setup_receiver_psk(
    enc: &[u8],
    recipient: &KeyPair,
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    aead: Aead,
) -> Result<Context> {
    crate::setup_receiver_psk_with(enc, recipient, info, psk, psk_id, aead)
}

/// Set up a recipient's context in Auth mode (`SetupAuthR`), authenticating
/// `sender_public`.
pub fn setup_receiver_auth(
    enc: &[u8],
    recipient: &KeyPair,
    info: &[u8],
    sender_public: &[u8],
    aead: Aead,
) -> Result<Context> {
    crate::setup_receiver_auth_with(enc, recipient, info, sender_public, aead)
}

/// Set up a recipient's context in AuthPSK mode (`SetupAuthPSKR`),
/// authenticating both `sender_public` and `psk`/`psk_id`.
pub fn setup_receiver_auth_psk(
    enc: &[u8],
    recipient: &KeyPair,
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    sender_public: &[u8],
    aead: Aead,
) -> Result<Context> {
    crate::setup_receiver_auth_psk_with(enc, recipient, info, psk, psk_id, sender_public, aead)
}

impl crate::DhPrivate for KeyPair {
    fn kem(&self) -> crate::Kem {
        crate::Kem::P256Sha256
    }

    fn public_key(&self, out: &mut [u8]) -> Result<usize> {
        crate::write_front(&self.public, out)
    }

    /// The x-coordinate of `private * peer`, 32 bytes, after ECDH's own
    /// validation of the peer point.
    fn agree(&self, peer_public: &[u8], out: &mut [u8]) -> Result<usize> {
        ensure!(
            out.len() >= DH_LEN,
            InvalidLength,
            "hpke p-256 agreement buffer shorter than 32 bytes"
        );
        EcdhP256::agree(self.private.get(), peer_public, &mut out[..DH_LEN])?;
        Ok(DH_LEN)
    }
}

impl SelfTest for HpkeP256 {
    /// RFC 9180 appendix A.3.1: base mode, AES-128-GCM, both keys by
    /// `DeriveKeyPair` from `ikmE` and `ikmR`, then the first encryption,
    /// which the receiver opens. A published value: the CFRG's
    /// test-vectors.json carries the same case.
    fn self_test() -> Result<()> {
        let mut ikm_e = [0u8; 32];
        ic_core::codec::hex_decode(
            b"4270e54ffd08d79d5928020af4686d8f6b7d35dbe470265f1f5aa22816ce860e",
            &mut ikm_e,
        )?;
        let mut ikm_r = [0u8; 32];
        ic_core::codec::hex_decode(
            b"668b37171f1072f3cf12ea8a236a45df23fc13b82af3609ad1e354f6ef817550",
            &mut ikm_r,
        )?;
        let mut info = [0u8; 20];
        ic_core::codec::hex_decode(b"4f6465206f6e2061204772656369616e2055726e", &mut info)?;
        let mut message = [0u8; 29];
        ic_core::codec::hex_decode(
            b"4265617574792069732074727574682c20747275746820626561757479",
            &mut message,
        )?;
        let mut want = [0u8; 29 + crate::TAG_LEN];
        ic_core::codec::hex_decode(
            b"5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f9076ac232e3ab2523f39513434",
            &mut want,
        )?;

        let ephemeral = KeyPair::derive(&ikm_e)?;
        let recipient = KeyPair::derive(&ikm_r)?;
        let (enc, mut sender) =
            setup_sender_with_ephemeral(recipient.public(), &info, Aead::Aes128Gcm, &ephemeral)?;
        let plaintext = message;
        let mut tag = [0u8; crate::TAG_LEN];
        sender.seal_in_place(b"Count-0", &mut message, &mut tag)?;
        let sealed =
            ic_core::ct::verify(&want[..29], &message) && ic_core::ct::verify(&want[29..], &tag);
        ensure!(
            sealed,
            SelfTestFailed,
            "hpke p-256: sealed ciphertext differs from RFC 9180 A.3.1"
        );
        let mut receiver = setup_receiver(&enc, &recipient, &info, Aead::Aes128Gcm)?;
        receiver.open_in_place(b"Count-0", &mut message, &tag)?;
        ensure!(
            ic_core::ct::verify(&plaintext, &message),
            SelfTestFailed,
            "hpke p-256: opened plaintext differs"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{format, vec, vec::Vec};

    #[test]
    fn self_test_passes() {
        HpkeP256::self_test().unwrap();
    }

    /// RFC 9180 appendix A.3.1's `DeriveKeyPair`: `ikmE` and `ikmR` give the
    /// appendix's `skEm`, `pkEm`, `skRm` and `pkRm`.
    #[test]
    fn derive_key_pair_matches_rfc9180_a3_1() {
        let hex = |h: &str| {
            let mut out = std::vec![0u8; h.len() / 2];
            ic_core::codec::hex_decode(h.as_bytes(), &mut out).unwrap();
            out
        };
        let e = KeyPair::derive(&hex(
            "4270e54ffd08d79d5928020af4686d8f6b7d35dbe470265f1f5aa22816ce860e",
        ))
        .unwrap();
        let r = KeyPair::derive(&hex(
            "668b37171f1072f3cf12ea8a236a45df23fc13b82af3609ad1e354f6ef817550",
        ))
        .unwrap();
        assert_eq!(
            e.private.get()[..],
            hex("4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb")[..],
            "skEm"
        );
        assert_eq!(
            e.public()[..],
            hex("04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4")[..],
            "pkEm"
        );
        assert_eq!(
            r.private.get()[..],
            hex("f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2")[..],
            "skRm"
        );
        assert_eq!(
            r.public()[..],
            hex("04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0")[..],
            "pkRm"
        );
    }

    /// The pairwise consistency test must actually reject a pair whose halves
    /// do not correspond.
    #[test]
    fn the_pairwise_consistency_test_rejects_a_mismatched_pair() {
        let a = KeyPair::from_private(&[1u8; 32]).unwrap();
        let b = KeyPair::from_private(&[2u8; 32]).unwrap();
        a.pairwise_consistency().unwrap();
        b.pairwise_consistency().unwrap();
        let crossed = KeyPair {
            private: Zeroizing::new(*a.private.get()),
            public: b.public,
        };
        assert_eq!(
            crossed.pairwise_consistency().unwrap_err().kind(),
            ErrorKind::SelfTestFailed
        );
        let mut flipped = KeyPair::from_private(&[1u8; 32]).unwrap();
        flipped.public[64] ^= 0x01;
        assert!(flipped.pairwise_consistency().is_err());
    }

    /// The order of P-256, big-endian (SEC 2 section 2.4.2; SP 800-186
    /// section 3.2.1.3).
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];

    /// The order is the group's: `n - 1` is a valid private key and `n` is
    /// not, so the candidates below are on the boundary they claim to be.
    #[test]
    fn the_order_here_is_the_groups() {
        let mut n_minus_1 = N;
        n_minus_1[31] -= 1;
        KeyPair::from_private(&n_minus_1).unwrap();
        assert_eq!(
            KeyPair::from_private(&N).unwrap_err().kind(),
            ErrorKind::InvalidParameter
        );
    }

    /// The rejection loop skips zero, the order and anything above it, and
    /// takes the first valid candidate.
    #[test]
    fn derive_skips_out_of_range_candidates_in_order() {
        let mut n_minus_1 = N;
        n_minus_1[31] -= 1;
        let candidates = [[0u8; 32], N, [0xff; 32], n_minus_1, [1u8; 32]];
        let mut asked = Vec::new();
        let key = derive_from_candidates(|counter, out| {
            asked.push(counter);
            out.copy_from_slice(&candidates[counter as usize]);
            Ok(())
        })
        .unwrap();
        assert_eq!(asked, [0, 1, 2, 3], "stops at the first valid candidate");
        assert_eq!(
            key.public(),
            KeyPair::from_private(&n_minus_1).unwrap().public()
        );
    }

    #[test]
    fn derive_gives_up_after_256_candidates() {
        let mut asked = 0;
        let e = derive_from_candidates(|_, out| {
            asked += 1;
            out.copy_from_slice(&N);
            Ok(())
        })
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidParameter);
        assert_eq!(asked, 256);
    }

    #[test]
    fn derive_needs_32_bytes_of_ikm() {
        assert_eq!(
            KeyPair::derive(&[7u8; 31]).unwrap_err().kind(),
            ErrorKind::InvalidLength
        );
        assert!(KeyPair::derive(&[7u8; 32]).is_ok());
    }

    #[test]
    fn compressed_and_invalid_public_keys_are_refused() {
        let ephemeral = KeyPair::derive(&[1u8; 32]).unwrap();
        let recipient = KeyPair::derive(&[2u8; 32]).unwrap();
        let mut compressed = [0u8; 33];
        EcdhP256::public_key_compressed(&[0x22u8; 32], &mut compressed).unwrap();
        assert!(
            setup_sender_with_ephemeral(&compressed, b"", Aead::Aes128Gcm, &ephemeral).is_err()
        );
        assert!(setup_receiver(&compressed, &recipient, b"", Aead::Aes128Gcm).is_err());
        // Right length and prefix, off the curve.
        let mut off = *recipient.public();
        off[64] ^= 1;
        assert!(setup_sender_with_ephemeral(&off, b"", Aead::Aes128Gcm, &ephemeral).is_err());
        assert!(setup_receiver(&off, &recipient, b"", Aead::Aes128Gcm).is_err());
        // A hybrid-form prefix on a valid point.
        let mut hybrid = *recipient.public();
        hybrid[0] = 0x06;
        assert!(setup_sender_with_ephemeral(&hybrid, b"", Aead::Aes128Gcm, &ephemeral).is_err());
        assert!(setup_receiver(&hybrid, &recipient, b"", Aead::Aes128Gcm).is_err());
        // The identity has no uncompressed encoding; all zeros is not one.
        assert!(setup_receiver(&[0u8; 65], &recipient, b"", Aead::Aes128Gcm).is_err());
    }

    #[test]
    fn exports_reach_255_hash_lengths_and_no_further() {
        let mut rng = ic_drbg::Rng::from_entropy(&[3u8; 32], b"p256 export").unwrap();
        let recipient = KeyPair::generate(&mut rng).unwrap();
        let (enc, tx) = setup_sender(recipient.public(), b"", Aead::Aes128Gcm, &mut rng).unwrap();
        let rx = setup_receiver(&enc, &recipient, b"", Aead::Aes128Gcm).unwrap();
        let mut out = vec![0u8; MAX_EXPORT_LEN];
        tx.export(b"ctx", &mut out).unwrap();
        let mut theirs = vec![0u8; MAX_EXPORT_LEN];
        rx.export(b"ctx", &mut theirs).unwrap();
        assert_eq!(out, theirs);
        let mut over = vec![0u8; MAX_EXPORT_LEN + 1];
        assert!(tx.export(b"ctx", &mut over).is_err());
    }

    #[test]
    fn debug_shows_no_private_key() {
        let k = KeyPair::derive(&[5u8; 32]).unwrap();
        let s = format!("{k:?}");
        assert!(s.contains("public") && !s.contains("private"), "{s}");
    }
}
