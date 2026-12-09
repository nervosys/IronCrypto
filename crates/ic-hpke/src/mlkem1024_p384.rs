//! MLKEM1024-P384: a hybrid KEM of ML-KEM-1024 and P-384, combined with SHA3-256.
//!
//! draft-irtf-cfrg-concrete-hybrid-kems-04 (July 2026) section 4.3, built with
//! the CG framework of draft-irtf-cfrg-hybrid-kems-12 section 5.5. Both are
//! Internet-Drafts, not RFCs. The shared secret is
//!
//! ```text
//! SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384")
//! ```
//!
//! the C2PRI combiner: `ct_PQ` and `ek_PQ` are not hashed, because ML-KEM
//! satisfies ciphertext second-preimage resistance. It stays secret while
//! either ML-KEM-1024 (Module-LWE) or ECDH on P-384 does. This is the
//! category 5 hybrid; [`crate::xwing`] is the category 3 one.
//!
//! The decapsulation key is a 32-byte seed. [`generate_key_pair_derand`]
//! expands it with SHAKE256 to 112 bytes: `d` and `z` for ML-KEM-1024's
//! `KeyGen_internal` (the first 64), then the P-384 scalar (the last 48,
//! read as a big-endian integer; `RandomScalar` with `Nseed = Nscalar = 48`
//! has no second try, so a value of zero or at least the group order is an
//! error, with probability about 2^-190). Decapsulation expands it again.
//!
//! Encapsulation draws 80 bytes: the first 32 are ML-KEM's message `m`, the
//! last 48 the seed of the ephemeral P-384 scalar (post-quantum first, as in
//! the draft's appendix A).
//!
//! # Checked against
//!
//! The draft's ten test vectors from Appendix B.3
//! (`tests/data/mlkem1024-p384-vectors.json`, see `tests/mlkem1024_p384.rs`),
//! and the first of them in [`MlKem1024P384`'s self-test](MlKem1024P384).
//! Each vector's encapsulation randomness is one byte repeated, so the vectors
//! cannot tell the ML-KEM and P-384 halves of it apart; a test checks the split
//! against the draft's rule instead.
//! ML-KEM-1024 and P-384 are each checked against their own standards'
//! vectors in their crates.
//!
//! # Where this differs from the draft
//!
//! Encapsulation performs FIPS 203 section 7.2's check of the ML-KEM
//! encapsulation key, and ECDH's validation of `ek_T` (on the curve, not the
//! identity), as the draft requires of its components. Decapsulation refuses a
//! `ct_T` that is not a point on P-384. Whether a point is valid depends only
//! on public bytes, so the refusal reveals nothing; the ML-KEM half never
//! errors, by implicit rejection. Decapsulation does not check ML-KEM's
//! decapsulation key (section 7.3), because the key is rebuilt from the seed.

use ic_core::traits::internal::Digest;
use ic_core::traits::internal::Xof;
use ic_core::traits::{Algorithm, KeyAgreement, RandomSource, SelfTest};
use ic_core::{ensure, Result, Zeroize, Zeroizing};
use ic_ec::p384::EcdhP384;
use ic_hash::{Sha3_256, Shake256};
use ic_mlkem::kem1024 as mlkem;
use ic_mlkem::MlKem1024;

/// P-384 uncompressed point (SEC1) length.
pub(crate) const T_PUB: usize = 97;
/// P-384 scalar and x-coordinate length.
pub(crate) const T_SCALAR: usize = 48;

/// Decapsulation key: a 32-byte seed.
pub const DECAPS_KEY_LEN: usize = 32;
/// Encapsulation key: ML-KEM-1024's 1568 bytes, then P-384's 97.
pub const ENCAPS_KEY_LEN: usize = mlkem::ENCAPS_KEY_LEN + T_PUB;
/// Ciphertext: ML-KEM-1024's 1568 bytes, then P-384's 97.
pub const CIPHERTEXT_LEN: usize = mlkem::CIPHERTEXT_LEN + T_PUB;
/// Shared secret.
pub const SHARED_SECRET_LEN: usize = 32;
/// Randomness for [`encapsulate_derand`]: 32 for ML-KEM, 48 for P-384.
pub const ENCAPS_RANDOMNESS_LEN: usize = 32 + T_SCALAR;
/// What a seed expands to: ML-KEM's `d || z` (64 bytes), then P-384's scalar (48).
pub const EXPANDED_SEED_LEN: usize = 64 + T_SCALAR;

/// The combiner's label, `"MLKEM1024-P384"`: the draft gives it in hex as
/// 4d4c4b454d313032342d50333834.
const LABEL: [u8; 14] = [
    0x4d, 0x4c, 0x4b, 0x45, 0x4d, 0x31, 0x30, 0x32, 0x34, 0x2d, 0x50, 0x33, 0x38, 0x34,
];

/// The keys a seed expands to.
struct Expanded {
    /// ML-KEM-1024 decapsulation key.
    dk_pq: Zeroizing<[u8; mlkem::DECAPS_KEY_LEN]>,
    /// ML-KEM-1024 encapsulation key.
    ek_pq: [u8; mlkem::ENCAPS_KEY_LEN],
    /// P-384 secret scalar, big-endian.
    dk_t: Zeroizing<[u8; T_SCALAR]>,
    /// P-384 public key.
    ek_t: [u8; T_PUB],
}

/// SHAKE256(seed) into `out`, 112 bytes: ML-KEM's `d || z`, then the P-384
/// scalar's seed. Writes into caller-owned memory so no copy is left in a
/// callee frame.
pub(crate) fn expand_seed_into(seed: &[u8; DECAPS_KEY_LEN], out: &mut [u8; EXPANDED_SEED_LEN]) {
    let mut x = Shake256::default();
    <Shake256 as Xof>::update(&mut x, seed);
    x.finalize_xof(&mut out[..]);
}

/// SHAKE256(seed), 112 bytes: ML-KEM's `d || z`, then the P-384 scalar's seed.
///
/// For checking against the draft's vectors, whose `decapsulation_key_pq` is
/// the first 64 bytes and `decapsulation_key_t` the last 48. Both are secret.
pub fn expand_seed(seed: &[u8; DECAPS_KEY_LEN]) -> Zeroizing<[u8; EXPANDED_SEED_LEN]> {
    let mut wide = Zeroizing::new([0u8; EXPANDED_SEED_LEN]);
    expand_seed_into(seed, wide.get_mut());
    wide
}

impl Expanded {
    /// All zeros, for [`expand`] to fill.
    fn empty() -> Self {
        Self {
            dk_pq: Zeroizing::new([0u8; mlkem::DECAPS_KEY_LEN]),
            ek_pq: [0u8; mlkem::ENCAPS_KEY_LEN],
            dk_t: Zeroizing::new([0u8; T_SCALAR]),
            ek_t: [0u8; T_PUB],
        }
    }
}

/// `expandDecapsulationKey`: [`expand_seed`], split into ML-KEM's `d` and `z`
/// and the P-384 scalar, into `out`.
///
/// Into the caller's `Expanded`, which wipes its secret halves when it
/// drops. Built here and returned by value, the 3168-byte ML-KEM
/// decapsulation key and the P-384 scalar were copied into the caller, and
/// the copy left in this frame was wiped by nothing (docs/CONSTANT_TIME.md,
/// "HMAC, SHA-2 and HPKE residue").
fn expand(seed: &[u8; DECAPS_KEY_LEN], out: &mut Expanded) -> Result<()> {
    expand_parts(
        seed,
        &mut out.ek_pq,
        &mut out.ek_t,
        &mut out.dk_pq,
        &mut out.dk_t,
    )
}

/// [`expand`] into four buffers of the caller's: the encapsulation key's
/// two halves, ML-KEM-1024's decapsulation key and the P-384 scalar. What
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

    MlKem1024::keygen_deterministic(&d, &z, ek_pq, dk_pq)?;
    dk_t.copy_from_slice(&wide[64..112]);
    // Refuses zero and anything at or above the order: RandomScalar's failure.
    <EcdhP384 as KeyAgreement>::public_key(&dk_t[..], ek_t)
}

/// `C2PRICombiner(ss_PQ, ss_T, ct_T, ek_T, label)`:
/// `SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label)`.
///
/// Also the `KemCombiner` of draft-ietf-lamps-pq-composite-kem-23 section
/// 3.4, `SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label)`: the same
/// inputs in the same order, so [`crate::composite_kem`] calls this one.
pub(crate) fn c2pri_combine(
    ss_pq: &[u8; 32],
    ss_t: &[u8],
    ct_t: &[u8],
    ek_t: &[u8],
    label: &[u8],
    out: &mut [u8; 32],
) {
    let mut h = Sha3_256::new();
    h.update(ss_pq);
    h.update(ss_t);
    h.update(ct_t);
    h.update(ek_t);
    h.update(label);
    // The shared secret, into the caller's buffer: the state finished in
    // place and wiped as it drops, and this frame's digest wiped. Returned
    // by value, it was left here twice (docs/CONSTANT_TIME.md, "HMAC, SHA-2
    // and HPKE residue").
    let mut digest = h.finalize_in_place();
    out.copy_from_slice(&digest);
    digest.zeroize();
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
/// ML-KEM's message and `eseed[32..80]` the seed of the P-384 ephemeral scalar.
///
/// Validates the ML-KEM half of `ek` (FIPS 203 section 7.2) and the P-384
/// half (a point on the curve, not the identity) before using them.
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
    MlKem1024::validate_encapsulation_key(&ek_pq)?;

    let mut m = Zeroizing::new([0u8; 32]);
    let mut sk_e = Zeroizing::new([0u8; T_SCALAR]);
    m.copy_from_slice(&eseed[0..32]);
    sk_e.copy_from_slice(&eseed[32..80]);

    let mut ct_t = [0u8; T_PUB];
    <EcdhP384 as KeyAgreement>::public_key(&sk_e[..], &mut ct_t)?;
    let mut ss_t = Zeroizing::new([0u8; T_SCALAR]);
    <EcdhP384 as KeyAgreement>::agree(&sk_e[..], &ek_t, &mut ss_t[..])?;

    let mut ct_pq = [0u8; mlkem::CIPHERTEXT_LEN];
    let mut ss_pq = Zeroizing::new([0u8; 32]);
    MlKem1024::encapsulate_deterministic(&m, &ek_pq, &mut ct_pq, &mut ss_pq)?;

    c2pri_combine(&ss_pq, &ss_t[..], &ct_t, &ek_t, &LABEL, shared);
    ct[..mlkem::CIPHERTEXT_LEN].copy_from_slice(&ct_pq);
    ct[mlkem::CIPHERTEXT_LEN..].copy_from_slice(&ct_t);
    Ok(())
}

/// `Encapsulate(ek)`: [`encapsulate_derand`] with 80 bytes from `rng`.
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
/// secret, by ML-KEM's implicit rejection, not an error. A P-384 half that is
/// not a point on the curve is an error: see the module documentation.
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
/// decapsulation keys of both halves, and P-384's public key, which the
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

    let mut ss_pq = Zeroizing::new([0u8; 32]);
    MlKem1024::decapsulate(dk_pq, &ct_pq, &mut ss_pq)?;
    let mut ss_t = Zeroizing::new([0u8; T_SCALAR]);
    <EcdhP384 as KeyAgreement>::agree(&dk_t[..], &ct_t, &mut ss_t[..])?;

    c2pri_combine(&ss_pq, &ss_t[..], &ct_t, ek_t, &LABEL, shared);
    Ok(())
}

/// MLKEM1024-P384: the algorithm's name in the ontology (`mlkem1024-p384`)
/// and the type its known-answer test runs on. The operations are this
/// module's functions.
#[derive(Debug, Clone, Copy)]
pub struct MlKem1024P384;

impl Algorithm for MlKem1024P384 {
    const ID: &'static str = "mlkem1024-p384";
    const NAME: &'static str = "MLKEM1024-P384";
}

/// The draft's first vector (Appendix B.3), as hex: the seed, the 80 bytes of
/// randomness, and the shared secret.
const KAT_SEED: &[u8] = b"0000000000000000000000000000000000000000000000000000000000000000";
const KAT_ESEED: &[u8] = b"6464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464";
const KAT_SS: &[u8] = b"8c028c6ea72a1c59408e2b15dd8fed8008517e861cd2329b159bda1919ea656c";

impl SelfTest for MlKem1024P384 {
    /// The draft's first vector: key generation from its seed, encapsulation
    /// from its randomness, and decapsulation, each to its shared secret.
    fn self_test() -> Result<()> {
        let mut seed = [0u8; DECAPS_KEY_LEN];
        ic_core::codec::hex_decode(KAT_SEED, &mut seed)?;
        let mut eseed = [0u8; ENCAPS_RANDOMNESS_LEN];
        ic_core::codec::hex_decode(KAT_ESEED, &mut eseed)?;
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
        ensure!(ok, SelfTestFailed, "mlkem1024-p384");
        Ok(())
    }
}
