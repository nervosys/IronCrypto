//! A three-way hybrid KEM: ML-KEM-1024, FrodoKEM-1344-SHAKE and ECDH on
//! P-384, with an SP 800-227 key combiner over SHA-512.
//!
//! The shared secret holds while any one of the three does: ML-KEM-1024 on
//! module lattices (Module-LWE), FrodoKEM-1344 on plain, unstructured LWE, and
//! ECDH on the elliptic-curve discrete logarithm. It exists for the case the
//! two-way hybrids cannot cover: if Module-LWE has to be treated as broken,
//! [`crate::mlkem1024_p384`] is left with P-384 alone, which a quantum
//! computer breaks, while this one still has FrodoKEM. It costs for that: the
//! encapsulation key is 23,185 bytes, the ciphertext 23,361, and FrodoKEM's
//! work is a hundred times ML-KEM's. `ic recommend agree-key` offers it only
//! where a policy excludes what the smaller hybrids rest on, such as
//! `--without module-lwe`; ask for it by name otherwise.
//!
//! This is IronCrypto's construction, not a published one: no standard or
//! draft defines this combination, its encodings or its label, so nothing
//! else interoperates with it. Not FIPS approved -- FrodoKEM is not a FIPS
//! algorithm -- and not validated.
//!
//! # The combiner
//!
//! NIST SP 800-227 (September 2025), section 4.6.2, writes a combiner of `t`
//! shared secrets as
//!
//! ```text
//! K ← KDM((S1, S2, ··· , St), OtherInput) .        (14)
//! ```
//!
//! and says: "This publication approves the use of the key combiner (14) for
//! any t > 1 if at least one shared secret (i.e., S j for some j) is generated
//! from the key-establishment methods in SP 800-56A \[1\] or SP 800-56B \[2\] or an
//! approved KEM." It adds that "By choosing FixedInfo appropriately, one can
//! also construct approved key combiners of the form (14) that receive inputs
//! in addition to shared secrets, such as encapsulation keys, ciphertexts,
//! parameter sets, and domain separators." Here `t = 3`: ECDH on P-384 is an
//! SP 800-56A scheme and ML-KEM-1024 an approved KEM, so the clause's
//! condition is met twice over, and FrodoKEM's secret is the one "generated
//! in some other (not necessarily approved) manner". That describes the form
//! of the combiner; it is not a claim that this module, or this KEM, is
//! approved or validated. It is neither.
//!
//! The KDM is SP 800-56C Rev. 2's one-step key derivation (section 4.1) with
//! Option 1, `H = SHA-512`, the hash CNSA 2.0 lists beside SHA-384 (the wider
//! of the two, and one block of it covers the output), and `L = 256` bits, so
//! one block: `K(1) = H(counter || Z || FixedInfo)` with the 32-bit counter 1,
//! cut to its first 32 bytes. In full:
//!
//! ```text
//! K = SHA-512(00000001 || Z_ecdh || ss_mlkem || ss_frodo || FixedInfo)[0..32]
//! FixedInfo = ct_p384 || ct_mlkem || ct_frodo || ek_p384 || ek_mlkem || ek_frodo
//!             || "IronCrypto ML-KEM-1024+FrodoKEM-1344-SHAKE+ECDH-P-384 v1"
//! ```
//!
//! All three ciphertexts and all three encapsulation keys are bound in, as
//! section 4.6.3 recommends for a combiner that keeps the hybrid IND-CCA when
//! any one ingredient is (the ECDH KEM of section 5.1.1 is not claimed to be
//! IND-CCA, so its ciphertext must be hashed), and the label names the
//! components, their parameter sets, the order and the version. Every field
//! has a fixed length (48, 32, 32; 97, 1568, 21,696; 97, 1568, 21,520; 56), so
//! plain concatenation is unambiguous, which section 4.6.2 allows ("simple
//! concatenation can also be appropriate"). The order is this library's
//! choice: SP 800-227 prescribes none. ECDH's secret comes first, as
//! SP 800-56C Rev. 2 section 2 writes a hybrid secret `Z′ = Z || T` with the
//! SP 800-56A secret first; then ML-KEM's, then FrodoKEM's, and the
//! ciphertexts and keys in the same order.
//!
//! # Encodings
//!
//! - Encapsulation key, 23,185 bytes: `ek_mlkem` (1568) `|| ek_frodo` (21,520)
//!   `|| ek_p384`, a SEC 1 uncompressed P-384 point (97).
//! - Ciphertext, 23,361 bytes: `c_mlkem` (1568) `|| c_frodo` (21,696)
//!   `|| c_p384`, the ephemeral P-384 public key, uncompressed (97).
//! - Decapsulation key, 43,200 bytes: ML-KEM-1024's seed `d || z` (64), then
//!   FrodoKEM's secret key (43,088), then the P-384 scalar, big-endian (48).
//!   ML-KEM's expanded key and the P-384 public key are rebuilt from it on
//!   each decapsulation, so they cannot disagree with it.
//!
//! Any other length is refused with `InvalidLength`.
//!
//! ECDH is used as a KEM as SP 800-227 section 5.1.1 describes, from SP
//! 800-56A's C(1e, 1s, ECC CDH): the recipient's static key is the
//! encapsulation key, the sender's ephemeral public key is the ciphertext,
//! and `Z_ecdh` is the 48-byte x-coordinate. Every received point -- the
//! encapsulation key's on encapsulation, the ciphertext's on decapsulation --
//! gets SP 800-56A full public-key validation in `ic_ec` (coordinates below
//! `p`, on the curve, not the identity; P-384's cofactor is 1), and the scalar
//! multiplications are `ic_ec`'s constant-time ones.
//!
//! # Failures
//!
//! Decapsulation never reports a failure of ML-KEM or FrodoKEM: each rejects
//! implicitly, returning a pseudorandom secret for a tampered ciphertext, so
//! the combined key is simply different. A P-384 part that is not a valid
//! point is refused with `InvalidParameter`. That depends only on the public
//! ciphertext, so it reveals nothing about any key; a valid point that was
//! changed yields a different `Z_ecdh` and so a different key. Encapsulation
//! refuses an ML-KEM key that fails FIPS 203 section 7.2's modulus check and a
//! P-384 key that fails validation; every FrodoKEM key of the right length is
//! accepted, as FrodoKEM defines.
//!
//! # Checked against
//!
//! No third party publishes vectors for this combination. The combiner is
//! checked against an independent transcription, `scripts/gen_hybrid_kem_vectors.py`,
//! written from the text of SP 800-227 and SP 800-56C, not from this code,
//! and fed component values from published vectors: ACVP's ML-KEM-1024
//! encapsulation cases, the FrodoKEM designers' KAT file for
//! FrodoKEM-1344-SHAKE, and Wycheproof's P-384 ECDH cases
//! (`testvectors/mlkem1024-frodokem1344-ecdh-p384.json`). Each component is
//! checked against its own published vectors in its own crate. See
//! `docs/FIPS.md`.
//!
//! # Memory
//!
//! The keys and ciphertexts are large: take them in `Vec`s through the
//! `_slices` functions where the stack is small. Besides the caller's
//! buffers, decapsulation holds ML-KEM's expanded key and encapsulation key
//! while FrodoKEM's decapsulation runs below it: its own frame is 4.9 KiB,
//! measured from the stack adjustments of a release build for thumbv7em
//! without `std` (rustc 1.100). FrodoKEM's decapsulation is the deepest of
//! the three components, about 37 KiB there (`ic_frodokem`'s
//! documentation), so about 42 KiB in all, plus the hash. Key generation's
//! own frame is 3.1 KiB and encapsulation's under 1 KiB, each above its
//! components'. [`MlKem1024FrodoKem1344P384`]'s self-test frame holds a
//! patterned key and ciphertext, 46 KiB.

use ic_core::traits::internal::Digest;
use ic_core::traits::{Algorithm, KeyAgreement, RandomSource, SelfTest};
use ic_core::{ensure, Result, Zeroize, Zeroizing};
use ic_ec::p384::EcdhP384;
use ic_frodokem::FrodoKem1344Shake as Frodo;
use ic_hash::Sha512;
use ic_mlkem::kem1024 as mlkem;
use ic_mlkem::MlKem1024;

/// P-384 uncompressed point (SEC 1) length.
const T_PUB: usize = 97;
/// P-384 scalar and x-coordinate length.
const T_SCALAR: usize = 48;
/// ML-KEM-1024's seed, `d || z`.
const PQ_SEED: usize = 64;

const EK_FRODO: usize = ic_frodokem::PUBLIC_KEY_LEN;
const CT_FRODO: usize = ic_frodokem::CIPHERTEXT_LEN;
const DK_FRODO: usize = ic_frodokem::SECRET_KEY_LEN;

/// Encapsulation key: ML-KEM-1024's 1568 bytes, FrodoKEM-1344's 21,520, then
/// P-384's uncompressed point, 97.
pub const ENCAPS_KEY_LEN: usize = mlkem::ENCAPS_KEY_LEN + EK_FRODO + T_PUB;
/// Ciphertext: ML-KEM-1024's 1568 bytes, FrodoKEM-1344's 21,696, then the
/// ephemeral P-384 point, 97.
pub const CIPHERTEXT_LEN: usize = mlkem::CIPHERTEXT_LEN + CT_FRODO + T_PUB;
/// Decapsulation key: ML-KEM-1024's 64-byte seed, FrodoKEM-1344's 43,088-byte
/// secret key, then the 48-byte P-384 scalar.
pub const DECAPS_KEY_LEN: usize = PQ_SEED + DK_FRODO + T_SCALAR;
/// Shared secret.
pub const SHARED_SECRET_LEN: usize = 32;
/// Randomness for [`generate_key_pair_derand`]: ML-KEM's `d || z` (64),
/// FrodoKEM's `s || seedSE || z` (112), the P-384 scalar (48).
pub const KEYGEN_RANDOMNESS_LEN: usize = PQ_SEED + ic_frodokem::KEYGEN_RANDOMNESS_LEN + T_SCALAR;
/// Randomness for [`encapsulate_derand`]: ML-KEM's message `m` (32),
/// FrodoKEM's `u || salt` (96), the ephemeral P-384 scalar (48).
pub const ENCAPS_RANDOMNESS_LEN: usize = 32 + ic_frodokem::ENCAPS_RANDOMNESS_LEN + T_SCALAR;

const _: () = assert!(ENCAPS_KEY_LEN == 23_185);
const _: () = assert!(CIPHERTEXT_LEN == 23_361);
const _: () = assert!(DECAPS_KEY_LEN == 43_200);

/// The domain separator, the last field of `FixedInfo`.
pub const LABEL: &[u8; 56] = b"IronCrypto ML-KEM-1024+FrodoKEM-1344-SHAKE+ECDH-P-384 v1";

// Where each part starts in the wire encodings.
const EK_AT_FRODO: usize = mlkem::ENCAPS_KEY_LEN;
const EK_AT_P384: usize = EK_AT_FRODO + EK_FRODO;
const CT_AT_FRODO: usize = mlkem::CIPHERTEXT_LEN;
const CT_AT_P384: usize = CT_AT_FRODO + CT_FRODO;
const DK_AT_FRODO: usize = PQ_SEED;
const DK_AT_P384: usize = DK_AT_FRODO + DK_FRODO;

/// `&bytes[at..at + N]` as an array reference: never copies.
fn part<const N: usize>(bytes: &[u8], at: usize) -> Result<&[u8; N]> {
    bytes
        .get(at..at + N)
        .and_then(|s| s.try_into().ok())
        .ok_or(ic_core::err!(InvalidLength, "hybrid KEM field"))
}

/// As [`part`], mutable.
fn part_mut<const N: usize>(bytes: &mut [u8], at: usize) -> Result<&mut [u8; N]> {
    bytes
        .get_mut(at..at + N)
        .and_then(|s| s.try_into().ok())
        .ok_or(ic_core::err!(InvalidLength, "hybrid KEM field"))
}

/// The public inputs to the combiner, each at its fixed length.
struct Public<'a> {
    ct_p384: &'a [u8; T_PUB],
    ct_mlkem: &'a [u8; mlkem::CIPHERTEXT_LEN],
    ct_frodo: &'a [u8; CT_FRODO],
    ek_p384: &'a [u8; T_PUB],
    ek_mlkem: &'a [u8; mlkem::ENCAPS_KEY_LEN],
    ek_frodo: &'a [u8; EK_FRODO],
}

/// The SP 800-56C one-step KDF over the three secrets and `FixedInfo`; see
/// the module documentation. No branch depends on any input: SHA-512 is fed
/// every field whole, in a fixed order.
fn kdf(
    z_ecdh: &[u8; T_SCALAR],
    ss_mlkem: &[u8; 32],
    ss_frodo: &[u8; 32],
    p: &Public<'_>,
    out: &mut [u8; SHARED_SECRET_LEN],
) {
    let mut h = Sha512::new();
    h.update(&1u32.to_be_bytes());
    // Z = Z_ecdh || ss_mlkem || ss_frodo
    h.update(z_ecdh);
    h.update(ss_mlkem);
    h.update(ss_frodo);
    // FixedInfo
    h.update(p.ct_p384);
    h.update(p.ct_mlkem);
    h.update(p.ct_frodo);
    h.update(p.ek_p384);
    h.update(p.ek_mlkem);
    h.update(p.ek_frodo);
    h.update(LABEL);
    let mut digest = h.finalize();
    // L = 256 bits: the leftmost 32 bytes of K(1).
    out.copy_from_slice(&digest.as_ref()[..SHARED_SECRET_LEN]);
    digest.as_mut().zeroize();
}

/// The combiner on its own, from the three component secrets and the
/// encapsulation key and ciphertext in their wire encodings, for checking
/// against the transcription's vectors. Encapsulation and decapsulation call
/// the same code.
pub fn combine(
    z_ecdh: &[u8; T_SCALAR],
    ss_mlkem: &[u8; 32],
    ss_frodo: &[u8; 32],
    ek: &[u8; ENCAPS_KEY_LEN],
    ct: &[u8; CIPHERTEXT_LEN],
    shared: &mut [u8; SHARED_SECRET_LEN],
) -> Result<()> {
    let p = Public {
        ct_p384: part(ct, CT_AT_P384)?,
        ct_mlkem: part(ct, 0)?,
        ct_frodo: part(ct, CT_AT_FRODO)?,
        ek_p384: part(ek, EK_AT_P384)?,
        ek_mlkem: part(ek, 0)?,
        ek_frodo: part(ek, EK_AT_FRODO)?,
    };
    kdf(z_ecdh, ss_mlkem, ss_frodo, &p, shared);
    Ok(())
}

/// Key generation from given randomness: `randomness[0..64]` is ML-KEM's
/// `d || z`, `[64..176]` FrodoKEM's `s || seedSE || z`, and `[176..224]` the
/// P-384 scalar, big-endian, which must be in `[1, n - 1]` (refused with an
/// error otherwise; for uniform bytes that happens with probability about
/// 2^-190). For tests, and for rebuilding a key from stored randomness, which
/// is then as secret as the key.
pub fn generate_key_pair_derand(
    randomness: &[u8; KEYGEN_RANDOMNESS_LEN],
    dk: &mut [u8; DECAPS_KEY_LEN],
    ek: &mut [u8; ENCAPS_KEY_LEN],
) -> Result<()> {
    ic_core::module::operational()?;
    let d: &[u8; 32] = part(randomness, 0)?;
    let z: &[u8; 32] = part(randomness, 32)?;
    let frodo: &[u8; ic_frodokem::KEYGEN_RANDOMNESS_LEN] = part(randomness, PQ_SEED)?;
    let scalar: &[u8; T_SCALAR] = part(randomness, PQ_SEED + frodo.len())?;

    // P-384 first: the one step that can refuse its randomness, before
    // anything is written.
    <EcdhP384 as KeyAgreement>::public_key(scalar, part_mut::<T_PUB>(ek, EK_AT_P384)?)?;

    let mut dk_pq = Zeroizing::new([0u8; mlkem::DECAPS_KEY_LEN]);
    MlKem1024::keygen_deterministic(d, z, part_mut(ek, 0)?, &mut dk_pq)?;
    Frodo::keygen_deterministic(
        frodo,
        part_mut(ek, EK_AT_FRODO)?,
        part_mut(dk, DK_AT_FRODO)?,
    )?;
    dk[..32].copy_from_slice(d);
    dk[32..PQ_SEED].copy_from_slice(z);
    dk[DK_AT_P384..].copy_from_slice(scalar);
    Ok(())
}

/// A fresh key pair: [`generate_key_pair_derand`] with randomness from
/// `rng`. A P-384 scalar out of range, about one draw in 2^190, is drawn
/// again, up to eight times.
pub fn generate_key_pair<R: RandomSource + ?Sized>(
    rng: &mut R,
    dk: &mut [u8; DECAPS_KEY_LEN],
    ek: &mut [u8; ENCAPS_KEY_LEN],
) -> Result<()> {
    let mut randomness = Zeroizing::new([0u8; KEYGEN_RANDOMNESS_LEN]);
    rng.fill(&mut randomness[..])?;
    let at = KEYGEN_RANDOMNESS_LEN - T_SCALAR;
    for _ in 0..8 {
        if <EcdhP384 as KeyAgreement>::public_key(&randomness[at..], &mut [0u8; T_PUB]).is_ok() {
            return generate_key_pair_derand(&randomness, dk, ek);
        }
        rng.fill(&mut randomness[at..])?;
    }
    Err(ic_core::err!(
        InvalidParameter,
        "random source gave no valid P-384 scalar in eight draws"
    ))
}

/// Encapsulation from given randomness: `eseed[0..32]` is ML-KEM's message,
/// `[32..128]` FrodoKEM's `u || salt`, and `[128..176]` the ephemeral P-384
/// scalar. For known-answer tests only: reusing it with a key gives the same
/// shared secret again.
///
/// Refuses an ML-KEM key that fails FIPS 203 section 7.2's modulus check and
/// a P-384 key that is not a valid point, before using either.
pub fn encapsulate_derand(
    ek: &[u8; ENCAPS_KEY_LEN],
    eseed: &[u8; ENCAPS_RANDOMNESS_LEN],
    ct: &mut [u8; CIPHERTEXT_LEN],
    shared: &mut [u8; SHARED_SECRET_LEN],
) -> Result<()> {
    ic_core::module::operational()?;
    let ek_mlkem: &[u8; mlkem::ENCAPS_KEY_LEN] = part(ek, 0)?;
    let ek_frodo: &[u8; EK_FRODO] = part(ek, EK_AT_FRODO)?;
    let ek_p384: &[u8; T_PUB] = part(ek, EK_AT_P384)?;
    MlKem1024::validate_encapsulation_key(ek_mlkem)?;
    EcdhP384::validate_public_key(ek_p384)?;
    ensure!(
        ek_p384[0] == 0x04,
        InvalidParameter,
        "hybrid KEM P-384 key is not uncompressed"
    );

    let m: &[u8; 32] = part(eseed, 0)?;
    let frodo: &[u8; ic_frodokem::ENCAPS_RANDOMNESS_LEN] = part(eseed, 32)?;
    let sk_e: &[u8; T_SCALAR] = part(eseed, 32 + frodo.len())?;

    let mut z = Zeroizing::new([0u8; T_SCALAR]);
    <EcdhP384 as KeyAgreement>::public_key(sk_e, part_mut::<T_PUB>(ct, CT_AT_P384)?)?;
    <EcdhP384 as KeyAgreement>::agree(sk_e, ek_p384, &mut z[..])?;

    let mut ss_mlkem = Zeroizing::new([0u8; 32]);
    MlKem1024::encapsulate_deterministic(m, ek_mlkem, part_mut(ct, 0)?, &mut ss_mlkem)?;
    let mut ss_frodo = Zeroizing::new([0u8; 32]);
    Frodo::encapsulate_deterministic(frodo, ek_frodo, part_mut(ct, CT_AT_FRODO)?, &mut ss_frodo)?;

    combine(&z, &ss_mlkem, &ss_frodo, ek, ct, shared)
}

/// Encapsulate to `ek`: [`encapsulate_derand`] with 176 bytes from `rng`.
pub fn encapsulate<R: RandomSource + ?Sized>(
    rng: &mut R,
    ek: &[u8; ENCAPS_KEY_LEN],
    ct: &mut [u8; CIPHERTEXT_LEN],
    shared: &mut [u8; SHARED_SECRET_LEN],
) -> Result<()> {
    let mut eseed = Zeroizing::new([0u8; ENCAPS_RANDOMNESS_LEN]);
    rng.fill(&mut eseed[..])?;
    encapsulate_derand(ek, &eseed, ct, shared)
}

/// Decapsulate.
///
/// A tampered ML-KEM or FrodoKEM part gives a different, pseudorandom key by
/// implicit rejection, never an error; a P-384 part that is not a valid
/// point is refused (see the module documentation).
pub fn decapsulate(
    dk: &[u8; DECAPS_KEY_LEN],
    ct: &[u8; CIPHERTEXT_LEN],
    shared: &mut [u8; SHARED_SECRET_LEN],
) -> Result<()> {
    ic_core::module::operational()?;
    let d: &[u8; 32] = part(dk, 0)?;
    let z_pq: &[u8; 32] = part(dk, 32)?;
    let dk_frodo: &[u8; DK_FRODO] = part(dk, DK_AT_FRODO)?;
    let scalar: &[u8; T_SCALAR] = part(dk, DK_AT_P384)?;
    let ct_p384: &[u8; T_PUB] = part(ct, CT_AT_P384)?;

    let mut ek_p384 = [0u8; T_PUB];
    <EcdhP384 as KeyAgreement>::public_key(scalar, &mut ek_p384)?;
    ensure!(
        ct_p384[0] == 0x04,
        InvalidParameter,
        "hybrid KEM P-384 ciphertext is not uncompressed"
    );
    let mut z = Zeroizing::new([0u8; T_SCALAR]);
    <EcdhP384 as KeyAgreement>::agree(scalar, ct_p384, &mut z[..])?;

    let mut ek_mlkem = [0u8; mlkem::ENCAPS_KEY_LEN];
    let mut dk_pq = Zeroizing::new([0u8; mlkem::DECAPS_KEY_LEN]);
    MlKem1024::keygen_deterministic(d, z_pq, &mut ek_mlkem, &mut dk_pq)?;
    let mut ss_mlkem = Zeroizing::new([0u8; 32]);
    MlKem1024::decapsulate(&dk_pq, part(ct, 0)?, &mut ss_mlkem)?;

    let mut ss_frodo = Zeroizing::new([0u8; 32]);
    Frodo::decapsulate(dk_frodo, part(ct, CT_AT_FRODO)?, &mut ss_frodo)?;

    let p = Public {
        ct_p384,
        ct_mlkem: part(ct, 0)?,
        ct_frodo: part(ct, CT_AT_FRODO)?,
        ek_p384: &ek_p384,
        ek_mlkem: &ek_mlkem,
        ek_frodo: Frodo::public_key(dk_frodo)?,
    };
    kdf(&z, &ss_mlkem, &ss_frodo, &p, shared);
    Ok(())
}

/// [`generate_key_pair`] into buffers of any type, such as `Vec`s:
/// `InvalidLength` unless they are exactly [`DECAPS_KEY_LEN`] and
/// [`ENCAPS_KEY_LEN`] bytes.
pub fn generate_key_pair_slices<R: RandomSource + ?Sized>(
    rng: &mut R,
    dk: &mut [u8],
    ek: &mut [u8],
) -> Result<()> {
    ensure!(
        dk.len() == DECAPS_KEY_LEN,
        InvalidLength,
        "hybrid KEM decapsulation key"
    );
    ensure!(
        ek.len() == ENCAPS_KEY_LEN,
        InvalidLength,
        "hybrid KEM encapsulation key"
    );
    generate_key_pair(rng, part_mut(dk, 0)?, part_mut(ek, 0)?)
}

/// [`encapsulate`] on slices: `InvalidLength` unless each is exactly its
/// constant's length.
pub fn encapsulate_slices<R: RandomSource + ?Sized>(
    rng: &mut R,
    ek: &[u8],
    ct: &mut [u8],
    shared: &mut [u8],
) -> Result<()> {
    ensure!(
        ek.len() == ENCAPS_KEY_LEN,
        InvalidLength,
        "hybrid KEM encapsulation key"
    );
    ensure!(
        ct.len() == CIPHERTEXT_LEN,
        InvalidLength,
        "hybrid KEM ciphertext"
    );
    ensure!(
        shared.len() == SHARED_SECRET_LEN,
        InvalidLength,
        "hybrid KEM shared secret"
    );
    encapsulate(rng, part(ek, 0)?, part_mut(ct, 0)?, part_mut(shared, 0)?)
}

/// [`decapsulate`] on slices: `InvalidLength` unless each is exactly its
/// constant's length.
pub fn decapsulate_slices(dk: &[u8], ct: &[u8], shared: &mut [u8]) -> Result<()> {
    ensure!(
        dk.len() == DECAPS_KEY_LEN,
        InvalidLength,
        "hybrid KEM decapsulation key"
    );
    ensure!(
        ct.len() == CIPHERTEXT_LEN,
        InvalidLength,
        "hybrid KEM ciphertext"
    );
    ensure!(
        shared.len() == SHARED_SECRET_LEN,
        InvalidLength,
        "hybrid KEM shared secret"
    );
    decapsulate(part(dk, 0)?, part(ct, 0)?, part_mut(shared, 0)?)
}

/// ML-KEM-1024 + FrodoKEM-1344-SHAKE + ECDH P-384: the algorithm's name in
/// the ontology (`mlkem1024-frodokem1344-ecdh-p384`) and the type its
/// known-answer test runs on. The operations are this module's functions.
#[derive(Debug, Clone, Copy)]
pub struct MlKem1024FrodoKem1344P384;

impl Algorithm for MlKem1024FrodoKem1344P384 {
    const ID: &'static str = "mlkem1024-frodokem1344-ecdh-p384";
    const NAME: &'static str = "ML-KEM-1024 + FrodoKEM-1344-SHAKE + ECDH P-384";
}

/// Byte `i` of a self-test field: `(i * m + a) mod 256`.
fn pattern(out: &mut [u8], m: usize, a: usize) {
    for (i, b) in out.iter_mut().enumerate() {
        *b = (i.wrapping_mul(m).wrapping_add(a) & 0xff) as u8;
    }
}

/// The combiner over the self-test's patterns, from the `selftest` entry of
/// `testvectors/mlkem1024-frodokem1344-ecdh-p384.json`, which
/// `scripts/gen_hybrid_kem_vectors.py` computes from its own transcription of
/// SP 800-227 and SP 800-56C.
const KAT_KEY: &[u8] = b"032831fbf6aac7aaa777f5694157c9551e8805765d352e41e4398f601fc07533";

impl SelfTest for MlKem1024FrodoKem1344P384 {
    /// The combiner, through [`combine`], over a key, a ciphertext and three
    /// secrets that are fixed byte patterns, against the answer the
    /// independent transcription gives. The components have their own
    /// self-tests: ML-KEM-1024, FrodoKEM-1344-SHAKE and ECDH P-384 are each
    /// registered on their own. Holds the patterned key and ciphertext, 46
    /// KiB.
    fn self_test() -> Result<()> {
        let mut z = [0u8; T_SCALAR];
        let mut ss_mlkem = [0u8; 32];
        let mut ss_frodo = [0u8; 32];
        let mut ek = [0u8; ENCAPS_KEY_LEN];
        let mut ct = [0u8; CIPHERTEXT_LEN];
        pattern(&mut z, 3, 1);
        pattern(&mut ss_mlkem, 5, 2);
        pattern(&mut ss_frodo, 7, 3);
        pattern(&mut ct[CT_AT_P384..], 11, 4);
        pattern(&mut ct[..CT_AT_FRODO], 13, 5);
        pattern(&mut ct[CT_AT_FRODO..CT_AT_P384], 17, 6);
        pattern(&mut ek[EK_AT_P384..], 19, 7);
        pattern(&mut ek[..EK_AT_FRODO], 23, 8);
        pattern(&mut ek[EK_AT_FRODO..EK_AT_P384], 29, 9);

        let mut want = [0u8; SHARED_SECRET_LEN];
        ic_core::codec::hex_decode(KAT_KEY, &mut want)?;
        let mut got = [0u8; SHARED_SECRET_LEN];
        combine(&z, &ss_mlkem, &ss_frodo, &ek, &ct, &mut got)?;
        ensure!(
            ic_core::ct::verify(&want, &got),
            SelfTestFailed,
            "mlkem1024-frodokem1344-ecdh-p384"
        );
        Ok(())
    }
}
