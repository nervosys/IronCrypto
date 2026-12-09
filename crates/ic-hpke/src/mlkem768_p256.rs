//! MLKEM768-P256: a hybrid KEM of ML-KEM-768 and P-256, combined with SHA3-256.
//!
//! draft-irtf-cfrg-concrete-hybrid-kems-04 (July 2026) section 4.1, built with
//! the CG framework of draft-irtf-cfrg-hybrid-kems-12 section 5.5. Both are
//! Internet-Drafts, not RFCs. The shared secret is
//!
//! ```text
//! SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM768-P256")
//! ```
//!
//! the C2PRI combiner: `ct_PQ` and `ek_PQ` are not hashed, because ML-KEM
//! satisfies ciphertext second-preimage resistance. It stays secret while
//! either ML-KEM-768 (Module-LWE) or ECDH on P-256 does. This is the NIST
//! curve category 3 hybrid; [`crate::mlkem1024_p384`] is the category 5 one
//! and [`crate::xwing`] pairs ML-KEM-768 with X25519.
//!
//! The decapsulation key is a 32-byte seed. [`generate_key_pair_derand`]
//! expands it with SHAKE256 to 192 bytes: `d` and `z` for ML-KEM-768's
//! `KeyGen_internal` (the first 64), then 128 bytes for P-256's
//! `RandomScalar` (section 3.1.1: up to four 32-byte big-endian candidates,
//! taking the first in `[1, n - 1]`; all four failing has probability below
//! `2^-128`). Decapsulation expands it again.
//!
//! Encapsulation draws 160 bytes: the first 32 are ML-KEM's message `m`, the
//! last 128 the seed of the ephemeral P-256 scalar (post-quantum first).
//!
//! # Checked against
//!
//! The draft's ten test vectors from Appendix B.1
//! (`tests/data/mlkem768-p256-vectors.json`, see `tests/mlkem768_p256.rs`),
//! and the first of them in [`MlKem768P256`'s self-test](MlKem768P256).
//! Each vector's encapsulation randomness is one byte repeated, and every
//! vector's P-256 scalar succeeds on its first 32-byte chunk; dedicated unit
//! tests check the randomness split and `RandomScalar` rejection across all
//! four 32-byte chunks separately against the draft's rule.
//!
//! # Where this differs from the draft
//!
//! Encapsulation performs FIPS 203 section 7.2's check of the ML-KEM
//! encapsulation key, and ECDH's validation of `ek_T` (on the curve, not the
//! identity), as the draft requires of its components. Decapsulation refuses a
//! `ct_T` that is not an uncompressed point on P-256. Whether a point is valid
//! depends only on public bytes, so the refusal reveals nothing; the ML-KEM
//! half never errors, by implicit rejection. Decapsulation does not check
//! ML-KEM's decapsulation key (section 7.3), because the key is rebuilt from
//! the seed.

use crate::mlkem1024_p384::c2pri_combine;
use ic_core::traits::internal::Xof;
use ic_core::traits::{Algorithm, KeyAgreement, RandomSource, SelfTest};
use ic_core::{ensure, ErrorKind, Result, Zeroize, Zeroizing};
use ic_ec::p256::EcdhP256;
use ic_hash::Shake256;
use ic_mlkem::kem as mlkem;
use ic_mlkem::MlKem768;

/// P-256 uncompressed point (SEC1) length.
pub(crate) const T_PUB: usize = 65;
/// P-256 scalar and x-coordinate length.
pub(crate) const T_SCALAR: usize = 32;
/// P-256 `RandomScalar` seed length (`Nseed = 128`, four 32-byte candidates).
pub(crate) const T_SEED: usize = 128;

/// Decapsulation key: a 32-byte seed.
pub const DECAPS_KEY_LEN: usize = 32;
/// Encapsulation key: ML-KEM-768's 1184 bytes, then P-256's 65.
pub const ENCAPS_KEY_LEN: usize = mlkem::ENCAPS_KEY_LEN + T_PUB;
/// Ciphertext: ML-KEM-768's 1088 bytes, then P-256's 65.
pub const CIPHERTEXT_LEN: usize = mlkem::CIPHERTEXT_LEN + T_PUB;
/// Shared secret.
pub const SHARED_SECRET_LEN: usize = 32;
/// Randomness for [`encapsulate_derand`]: 32 for ML-KEM, 128 for P-256.
pub const ENCAPS_RANDOMNESS_LEN: usize = 32 + T_SEED;
/// What a seed expands to: ML-KEM's `d || z` (64 bytes), then P-256's
/// `RandomScalar` seed (128).
pub const EXPANDED_SEED_LEN: usize = 64 + T_SEED;

/// The combiner's label, `"MLKEM768-P256"`: the draft gives it in hex as
/// `4d4c4b454d3736382d50323536`.
const LABEL: [u8; 13] = [
    0x4d, 0x4c, 0x4b, 0x45, 0x4d, 0x37, 0x36, 0x38, 0x2d, 0x50, 0x32, 0x35, 0x36,
];

/// The keys a seed expands to.
struct Expanded {
    /// ML-KEM-768 decapsulation key.
    dk_pq: Zeroizing<[u8; mlkem::DECAPS_KEY_LEN]>,
    /// ML-KEM-768 encapsulation key.
    ek_pq: [u8; mlkem::ENCAPS_KEY_LEN],
    /// P-256 secret scalar, big-endian.
    dk_t: Zeroizing<[u8; T_SCALAR]>,
    /// P-256 public key.
    ek_t: [u8; T_PUB],
}

/// `SHAKE256(seed)` into `out`, 192 bytes: ML-KEM's `d || z` (64 bytes), then
/// P-256's `RandomScalar` seed (128 bytes). Writes into caller-owned memory
/// rather than returning by value so no copy of the scalar seed is left in a
/// callee frame.
pub(crate) fn expand_seed_into(seed: &[u8; DECAPS_KEY_LEN], out: &mut [u8; EXPANDED_SEED_LEN]) {
    let mut x = Shake256::default();
    <Shake256 as Xof>::update(&mut x, seed);
    x.finalize_xof(&mut out[..]);
}

/// `SHAKE256(seed)`, 192 bytes: ML-KEM's `d || z` (64 bytes), then P-256's
/// `RandomScalar` seed (128 bytes). Both are secret.
pub fn expand_seed(seed: &[u8; DECAPS_KEY_LEN]) -> Zeroizing<[u8; EXPANDED_SEED_LEN]> {
    let mut wide = Zeroizing::new([0u8; EXPANDED_SEED_LEN]);
    expand_seed_into(seed, wide.get_mut());
    wide
}

/// `RandomScalar(seed)` for P-256, draft-irtf-cfrg-concrete-hybrid-kems-04
/// section 3.1.1: scan up to four 32-byte big-endian slices of `seed`, taking
/// the first in `[1, n - 1]`, writing the scalar to `sk_out` and its
/// uncompressed public point to `pk_out`.
fn random_scalar_and_public(
    seed: &[u8],
    sk_out: &mut [u8; T_SCALAR],
    pk_out: &mut [u8; T_PUB],
) -> Result<()> {
    ensure!(
        seed.len() == T_SEED,
        InvalidLength,
        "mlkem768-p256: P-256 RandomScalar seed must be 128 bytes"
    );
    for chunk in seed.chunks_exact(T_SCALAR) {
        sk_out.copy_from_slice(chunk);
        match <EcdhP256 as KeyAgreement>::public_key(&sk_out[..], pk_out) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == ErrorKind::InvalidParameter => {
                sk_out.zeroize();
                continue;
            }
            Err(e) => {
                sk_out.zeroize();
                return Err(e);
            }
        }
    }
    sk_out.zeroize();
    Err(ic_core::err!(
        InvalidParameter,
        "mlkem768-p256: P-256 RandomScalar rejection sampling failed"
    ))
}

impl Expanded {
    fn empty() -> Self {
        Self {
            dk_pq: Zeroizing::new([0u8; mlkem::DECAPS_KEY_LEN]),
            ek_pq: [0u8; mlkem::ENCAPS_KEY_LEN],
            dk_t: Zeroizing::new([0u8; T_SCALAR]),
            ek_t: [0u8; T_PUB],
        }
    }
}

fn expand(seed: &[u8; DECAPS_KEY_LEN], out: &mut Expanded) -> Result<()> {
    expand_parts(
        seed,
        &mut out.ek_pq,
        &mut out.ek_t,
        &mut out.dk_pq,
        &mut out.dk_t,
    )
}

/// Expand `seed` into four buffers of the caller's: the encapsulation key's
/// two halves, ML-KEM-768's decapsulation key and the P-256 scalar. What
/// `pq::KeyPair` holds, so that a decapsulation need not expand the seed.
pub(crate) fn expand_parts(
    seed: &[u8; DECAPS_KEY_LEN],
    ek_pq: &mut [u8; mlkem::ENCAPS_KEY_LEN],
    ek_t: &mut [u8; T_PUB],
    dk_pq: &mut [u8; mlkem::DECAPS_KEY_LEN],
    dk_t: &mut [u8; T_SCALAR],
) -> Result<()> {
    let mut wide = Zeroizing::new([0u8; EXPANDED_SEED_LEN]);
    expand_seed_into(seed, wide.get_mut());

    let mut d = Zeroizing::new([0u8; 32]);
    let mut z = Zeroizing::new([0u8; 32]);
    d.copy_from_slice(&wide[0..32]);
    z.copy_from_slice(&wide[32..64]);

    MlKem768::keygen_deterministic(&d, &z, ek_pq, dk_pq)?;
    random_scalar_and_public(&wide[64..EXPANDED_SEED_LEN], dk_t, ek_t)
}

/// `GenerateKeyPairDerand(seed)`: the encapsulation key of the seed.
///
/// The seed is the decapsulation key; keep it secret and draw it from
/// [`generate_key_pair`]'s random source in production.
pub fn generate_key_pair_derand(
    seed: &[u8; DECAPS_KEY_LEN],
    ek: &mut [u8; ENCAPS_KEY_LEN],
) -> Result<()> {
    ic_core::module::operational()?;
    let mut e = Expanded::empty();
    expand(seed, &mut e)?;
    ek[..mlkem::ENCAPS_KEY_LEN].copy_from_slice(&e.ek_pq);
    ek[mlkem::ENCAPS_KEY_LEN..].copy_from_slice(&e.ek_t);
    Ok(())
}

/// `GenerateKeyPair()`: a fresh 32-byte seed from `rng` and its encapsulation
/// key.
pub fn generate_key_pair<R: RandomSource + ?Sized>(
    rng: &mut R,
    seed: &mut [u8; DECAPS_KEY_LEN],
    ek: &mut [u8; ENCAPS_KEY_LEN],
) -> Result<()> {
    rng.fill(seed)?;
    generate_key_pair_derand(seed, ek)
}

/// `EncapsulateDerand(ek, eseed)`, for tests and vectors: `eseed[0..32]` is
/// ML-KEM's message and `eseed[32..160]` the seed of the P-256 ephemeral
/// scalar (`RandomScalar`).
///
/// Validates the ML-KEM half of `ek` (FIPS 203 section 7.2) and the P-256
/// half (an uncompressed point on the curve, not the identity) before using
/// them.
pub fn encapsulate_derand(
    ek: &[u8; ENCAPS_KEY_LEN],
    eseed: &[u8; ENCAPS_RANDOMNESS_LEN],
    ct: &mut [u8; CIPHERTEXT_LEN],
    shared: &mut [u8; SHARED_SECRET_LEN],
) -> Result<()> {
    ic_core::module::operational()?;
    let mut ek_pq = [0u8; mlkem::ENCAPS_KEY_LEN];
    ek_pq.copy_from_slice(&ek[..mlkem::ENCAPS_KEY_LEN]);
    let mut ek_t = [0u8; T_PUB];
    ek_t.copy_from_slice(&ek[mlkem::ENCAPS_KEY_LEN..]);
    ensure!(
        ek_t[0] == 0x04,
        InvalidParameter,
        "mlkem768-p256: P-256 encapsulation key must be uncompressed"
    );
    MlKem768::validate_encapsulation_key(&ek_pq)?;

    let mut m = Zeroizing::new([0u8; 32]);
    m.copy_from_slice(&eseed[0..32]);
    let mut sk_e = Zeroizing::new([0u8; T_SCALAR]);
    let mut ct_t = [0u8; T_PUB];
    random_scalar_and_public(&eseed[32..ENCAPS_RANDOMNESS_LEN], &mut sk_e, &mut ct_t)?;

    let mut ss_t = Zeroizing::new([0u8; T_SCALAR]);
    <EcdhP256 as KeyAgreement>::agree(&sk_e[..], &ek_t, &mut ss_t[..])?;

    let mut ct_pq = [0u8; mlkem::CIPHERTEXT_LEN];
    let mut ss_pq = Zeroizing::new([0u8; 32]);
    MlKem768::encapsulate_deterministic(&m, &ek_pq, &mut ct_pq, &mut ss_pq)?;

    c2pri_combine(&ss_pq, &ss_t[..], &ct_t, &ek_t, &LABEL, shared);
    ct[..mlkem::CIPHERTEXT_LEN].copy_from_slice(&ct_pq);
    ct[mlkem::CIPHERTEXT_LEN..].copy_from_slice(&ct_t);
    Ok(())
}

/// `Encapsulate(ek)`: [`encapsulate_derand`] with 160 bytes from `rng`.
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

/// `Decapsulate(ct, seed)`.
///
/// A ciphertext whose ML-KEM half was tampered with yields a pseudorandom
/// secret, by ML-KEM's implicit rejection, not an error. A P-256 half that is
/// not an uncompressed point on the curve is an error.
pub fn decapsulate(
    seed: &[u8; DECAPS_KEY_LEN],
    ct: &[u8; CIPHERTEXT_LEN],
    shared: &mut [u8; SHARED_SECRET_LEN],
) -> Result<()> {
    ic_core::module::operational()?;
    let mut e = Expanded::empty();
    expand(seed, &mut e)?;
    decapsulate_parts(&e.dk_pq, &e.dk_t, &e.ek_t, ct, shared)
}

/// [`decapsulate`] with the seed already expanded ([`expand_parts`]): the
/// decapsulation keys of both halves, and P-256's public key, which the
/// combiner takes.
pub(crate) fn decapsulate_parts(
    dk_pq: &[u8; mlkem::DECAPS_KEY_LEN],
    dk_t: &[u8; T_SCALAR],
    ek_t: &[u8; T_PUB],
    ct: &[u8; CIPHERTEXT_LEN],
    shared: &mut [u8; SHARED_SECRET_LEN],
) -> Result<()> {
    let mut ct_pq = [0u8; mlkem::CIPHERTEXT_LEN];
    ct_pq.copy_from_slice(&ct[..mlkem::CIPHERTEXT_LEN]);
    let mut ct_t = [0u8; T_PUB];
    ct_t.copy_from_slice(&ct[mlkem::CIPHERTEXT_LEN..]);
    ensure!(
        ct_t[0] == 0x04,
        InvalidParameter,
        "mlkem768-p256: P-256 ciphertext must be uncompressed"
    );

    let mut ss_pq = Zeroizing::new([0u8; 32]);
    MlKem768::decapsulate(dk_pq, &ct_pq, &mut ss_pq)?;
    let mut ss_t = Zeroizing::new([0u8; T_SCALAR]);
    <EcdhP256 as KeyAgreement>::agree(&dk_t[..], &ct_t, &mut ss_t[..])?;

    c2pri_combine(&ss_pq, &ss_t[..], &ct_t, ek_t, &LABEL, shared);
    Ok(())
}

/// MLKEM768-P256: the algorithm's name in the ontology (`mlkem768-p256`)
/// and the type its known-answer test runs on. The operations are this
/// module's functions.
#[derive(Debug, Clone, Copy)]
pub struct MlKem768P256;

impl Algorithm for MlKem768P256 {
    const ID: &'static str = "mlkem768-p256";
    const NAME: &'static str = "MLKEM768-P256";
}

/// The draft's first vector (Appendix B.1), as hex: the seed, the 160 bytes of
/// randomness (`0x64` repeated), and the shared secret.
const KAT_SEED: &[u8] = b"0000000000000000000000000000000000000000000000000000000000000000";
const KAT_SS: &[u8] = b"9bd018e869bb01b63fb8f5da374a73d347ea14cb2bc570b13d0908e2288ec456";

impl SelfTest for MlKem768P256 {
    /// The draft's first vector (Appendix B.1): key generation from its seed,
    /// encapsulation from its randomness, and decapsulation, each to its
    /// shared secret.
    fn self_test() -> Result<()> {
        let mut seed = [0u8; DECAPS_KEY_LEN];
        ic_core::codec::hex_decode(KAT_SEED, &mut seed)?;
        let eseed = [0x64u8; ENCAPS_RANDOMNESS_LEN];
        let mut want = [0u8; 32];
        ic_core::codec::hex_decode(KAT_SS, &mut want)?;

        let mut ek = [0u8; ENCAPS_KEY_LEN];
        generate_key_pair_derand(&seed, &mut ek)?;
        let mut ct = [0u8; CIPHERTEXT_LEN];
        let mut sent = [0u8; 32];
        encapsulate_derand(&ek, &eseed, &mut ct, &mut sent)?;
        let mut got = [0u8; 32];
        decapsulate(&seed, &ct, &mut got)?;
        let ok = ic_core::ct::verify(&want, &sent) & ic_core::ct::verify(&want, &got);
        seed.zeroize();
        ensure!(ok, SelfTestFailed, "mlkem768-p256");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// P-256 group order `n`, big-endian.
    const P256_ORDER: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];

    #[test]
    fn self_test_passes() {
        MlKem768P256::self_test().unwrap();
    }

    /// `RandomScalar` rejection sampling across all four 32-byte chunks
    /// (Appendix B.1 vectors all succeed on chunk 0, so this exercises the
    /// rejection path directly against section 3.1.1's rule).
    #[test]
    fn random_scalar_rejects_zero_and_at_or_above_order_across_chunks() {
        let mut good = [0u8; 32];
        good[31] = 7;

        let bad_chunks: [[u8; 32]; 3] = [[0u8; 32], P256_ORDER, [0xffu8; 32]];

        for target_idx in 0..4usize {
            let mut seed = [0u8; T_SEED];
            for (i, chunk) in seed.chunks_exact_mut(32).enumerate() {
                if i < target_idx {
                    chunk.copy_from_slice(&bad_chunks[i % bad_chunks.len()]);
                } else if i == target_idx {
                    chunk.copy_from_slice(&good);
                } else {
                    chunk.fill(0x42);
                }
            }
            let mut sk = [0u8; T_SCALAR];
            let mut pk = [0u8; T_PUB];
            random_scalar_and_public(&seed, &mut sk, &mut pk).unwrap();
            assert_eq!(sk, good, "chunk {target_idx}");
            let mut want_pk = [0u8; T_PUB];
            <EcdhP256 as KeyAgreement>::public_key(&good, &mut want_pk).unwrap();
            assert_eq!(pk, want_pk, "chunk {target_idx} pk");
        }

        // All four chunks out of range -> InvalidParameter, sk wiped.
        let mut all_bad = [0u8; T_SEED];
        all_bad[0..32].fill(0x00);
        all_bad[32..64].copy_from_slice(&P256_ORDER);
        all_bad[64..96].fill(0xff);
        let mut n_plus_1 = P256_ORDER;
        n_plus_1[31] = n_plus_1[31].wrapping_add(1);
        all_bad[96..128].copy_from_slice(&n_plus_1);
        let mut sk = [0xAAu8; T_SCALAR];
        let mut pk = [0u8; T_PUB];
        let err = random_scalar_and_public(&all_bad, &mut sk, &mut pk).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidParameter);
        assert_eq!(sk, [0u8; T_SCALAR], "rejected scalar must be wiped");
    }
}
