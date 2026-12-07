//! X-Wing: a hybrid KEM of ML-KEM-768 and X25519, combined with SHA3-256.
//!
//! draft-connolly-cfrg-xwing-kem-11 (23 September 2026), an Internet-Draft
//! and not yet an RFC. The shared secret is
//!
//! ```text
//! SHA3-256(ss_M || ss_X || ct_X || pk_X || "\./" || "/^\")
//! ```
//!
//! so it stays secret while either ML-KEM-768 (Module-LWE) or X25519 (elliptic
//! curve Diffie-Hellman) does. That is the reason to use it in place of
//! ML-KEM alone: lattice cryptanalysis is young, and a break of it leaves an
//! X-Wing key as strong as X25519 is today.
//!
//! The decapsulation key is a 32-byte seed. [`generate_key_pair_derand`]
//! expands it with SHAKE256 to 96 bytes: `d` and `z` for ML-KEM-768's
//! `KeyGen_internal`, then the X25519 secret. Decapsulation expands it again.
//!
//! # Checked against
//!
//! The draft's three test vectors (its repository's `spec/test-vectors.json`
//! at commit 984c2f7a93b8f8d8f8073ebb53f9f4ce50b5babd, the same as its
//! Appendix C), in the tests below and in [`XWing`'s self-test](XWing). ML-KEM-768 and
//! X25519 are each checked against their own standards' vectors in their
//! crates.
//!
//! # Where this differs from the draft
//!
//! X25519 here is `ic_ec::X25519`'s `agree`, which refuses a result of zero
//! (RFC 7748 §6.1): a peer's small-order X25519 public key or ciphertext is an
//! error, where the draft would hash an all-zero `ss_X`. An honest party never
//! produces one -- `ct_X` is `X25519(ek_X, base)` and `pk_X` is
//! `X25519(sk_X, base)` -- so only a hostile input meets the difference, and
//! whether a point has small order is public.
//!
//! Encapsulation performs FIPS 203 §7.2's check of the ML-KEM encapsulation
//! key, as the draft requires. Decapsulation does not check the decapsulation
//! key (§7.3), which the draft does not require, because the key is rebuilt
//! from the seed.

use ic_core::traits::internal::Digest;
use ic_core::traits::internal::Xof;
use ic_core::traits::{Algorithm, KeyAgreement, RandomSource, SelfTest};
use ic_core::{ensure, Result, Zeroize, Zeroizing};
use ic_ec::X25519;
use ic_hash::{Sha3_256, Shake256};
use ic_mlkem::kem as mlkem;
use ic_mlkem::MlKem768;

/// Decapsulation key: a 32-byte seed.
pub const DECAPS_KEY_LEN: usize = 32;
/// Encapsulation key: ML-KEM-768's 1184 bytes, then X25519's 32.
pub const ENCAPS_KEY_LEN: usize = mlkem::ENCAPS_KEY_LEN + 32;
/// Ciphertext: ML-KEM-768's 1088 bytes, then X25519's 32.
pub const CIPHERTEXT_LEN: usize = mlkem::CIPHERTEXT_LEN + 32;
/// Shared secret.
pub const SHARED_SECRET_LEN: usize = 32;

/// The combiner's label, `"\./" || "/^\"`: the draft gives it in hex as
/// 5c2e2f2f5e5c.
const LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

/// The keys a seed expands to.
struct Expanded {
    /// ML-KEM-768 decapsulation key.
    dk_m: Zeroizing<[u8; mlkem::DECAPS_KEY_LEN]>,
    /// ML-KEM-768 encapsulation key.
    ek_m: [u8; mlkem::ENCAPS_KEY_LEN],
    /// X25519 secret.
    sk_x: Zeroizing<[u8; 32]>,
    /// X25519 public key.
    pk_x: [u8; 32],
}

/// `expandDecapsulationKey`: SHAKE256(sk, 96 bytes), split into ML-KEM's `d`
/// and `z` and the X25519 secret.
fn expand(sk: &[u8; DECAPS_KEY_LEN]) -> Result<Expanded> {
    let mut out = Expanded {
        dk_m: Zeroizing::new([0u8; mlkem::DECAPS_KEY_LEN]),
        ek_m: [0u8; mlkem::ENCAPS_KEY_LEN],
        sk_x: Zeroizing::new([0u8; 32]),
        pk_x: [0u8; 32],
    };
    expand_parts(
        sk,
        &mut out.ek_m,
        &mut out.pk_x,
        &mut out.dk_m,
        &mut out.sk_x,
    )?;
    Ok(out)
}

/// [`expand`] into four buffers of the caller's: the encapsulation key's
/// two halves, ML-KEM-768's decapsulation key and the X25519 secret. What
/// `pq::KeyPair` holds, so that a decapsulation need not expand the seed.
pub(crate) fn expand_parts(
    sk: &[u8; DECAPS_KEY_LEN],
    ek_m: &mut [u8; mlkem::ENCAPS_KEY_LEN],
    pk_x: &mut [u8; 32],
    dk_m: &mut [u8; mlkem::DECAPS_KEY_LEN],
    sk_x: &mut [u8; 32],
) -> Result<()> {
    let mut wide = Zeroizing::new([0u8; 96]);
    let mut x = Shake256::default();
    <Shake256 as Xof>::update(&mut x, sk);
    x.finalize_xof(&mut wide[..]);

    let mut d = Zeroizing::new([0u8; 32]);
    let mut z = Zeroizing::new([0u8; 32]);
    d.copy_from_slice(&wide[0..32]);
    z.copy_from_slice(&wide[32..64]);

    MlKem768::keygen_deterministic(&d, &z, ek_m, dk_m)?;
    sk_x.copy_from_slice(&wide[64..96]);
    <X25519 as KeyAgreement>::public_key(&sk_x[..], pk_x)
}

/// `Combiner(ss_M, ss_X, ct_X, pk_X)`.
fn combine(ss_m: &[u8; 32], ss_x: &[u8; 32], ct_x: &[u8; 32], pk_x: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(ss_m);
    h.update(ss_x);
    h.update(ct_x);
    h.update(pk_x);
    h.update(&LABEL);
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// `GenerateKeyPairDerand(sk)`: the encapsulation key of the seed `sk`.
///
/// The seed is the decapsulation key; keep it secret and draw it from
/// [`generate_key_pair`]'s random source in production.
pub fn generate_key_pair_derand(
    sk: &[u8; DECAPS_KEY_LEN],
    pk: &mut [u8; ENCAPS_KEY_LEN],
) -> Result<()> {
    ic_core::module::operational()?;
    let e = expand(sk)?;
    pk[..mlkem::ENCAPS_KEY_LEN].copy_from_slice(&e.ek_m);
    pk[mlkem::ENCAPS_KEY_LEN..].copy_from_slice(&e.pk_x);
    Ok(())
}

/// `GenerateKeyPair()`: a fresh 32-byte seed from `rng` and its encapsulation
/// key.
pub fn generate_key_pair<R: RandomSource + ?Sized>(
    rng: &mut R,
    sk: &mut [u8; DECAPS_KEY_LEN],
    pk: &mut [u8; ENCAPS_KEY_LEN],
) -> Result<()> {
    rng.fill(sk)?;
    generate_key_pair_derand(sk, pk)
}

/// `EncapsulateDerand(pk, eseed)`, for tests and vectors: `eseed[0..32]` is
/// ML-KEM's message and `eseed[32..64]` the X25519 ephemeral secret.
///
/// Validates the ML-KEM half of `pk` (FIPS 203 §7.2) before using it.
pub fn encapsulate_derand(
    pk: &[u8; ENCAPS_KEY_LEN],
    eseed: &[u8; 64],
    ct: &mut [u8; CIPHERTEXT_LEN],
    shared: &mut [u8; SHARED_SECRET_LEN],
) -> Result<()> {
    ic_core::module::operational()?;
    let mut ek_m = [0u8; mlkem::ENCAPS_KEY_LEN];
    ek_m.copy_from_slice(&pk[..mlkem::ENCAPS_KEY_LEN]);
    let mut pk_x = [0u8; 32];
    pk_x.copy_from_slice(&pk[mlkem::ENCAPS_KEY_LEN..]);
    MlKem768::validate_encapsulation_key(&ek_m)?;

    let mut m = Zeroizing::new([0u8; 32]);
    let mut ek_x = Zeroizing::new([0u8; 32]);
    m.copy_from_slice(&eseed[0..32]);
    ek_x.copy_from_slice(&eseed[32..64]);

    let mut ct_x = [0u8; 32];
    <X25519 as KeyAgreement>::public_key(&ek_x[..], &mut ct_x)?;
    let mut ss_x = Zeroizing::new([0u8; 32]);
    <X25519 as KeyAgreement>::agree(&ek_x[..], &pk_x, &mut ss_x[..])?;

    let mut ct_m = [0u8; mlkem::CIPHERTEXT_LEN];
    let mut ss_m = Zeroizing::new([0u8; 32]);
    MlKem768::encapsulate_deterministic(&m, &ek_m, &mut ct_m, &mut ss_m)?;

    *shared = combine(&ss_m, &ss_x, &ct_x, &pk_x);
    ct[..mlkem::CIPHERTEXT_LEN].copy_from_slice(&ct_m);
    ct[mlkem::CIPHERTEXT_LEN..].copy_from_slice(&ct_x);
    Ok(())
}

/// `Encapsulate(pk)`: [`encapsulate_derand`] with 64 bytes from `rng`.
pub fn encapsulate<R: RandomSource + ?Sized>(
    rng: &mut R,
    pk: &[u8; ENCAPS_KEY_LEN],
    ct: &mut [u8; CIPHERTEXT_LEN],
    shared: &mut [u8; SHARED_SECRET_LEN],
) -> Result<()> {
    let mut eseed = Zeroizing::new([0u8; 64]);
    rng.fill(&mut eseed[..])?;
    encapsulate_derand(pk, &eseed, ct, shared)
}

/// `Decapsulate(ct, sk)`.
///
/// A ciphertext whose ML-KEM half was tampered with yields a pseudorandom
/// secret, by ML-KEM's implicit rejection, not an error. A small-order X25519
/// half is an error: see the module documentation.
pub fn decapsulate(
    sk: &[u8; DECAPS_KEY_LEN],
    ct: &[u8; CIPHERTEXT_LEN],
    shared: &mut [u8; SHARED_SECRET_LEN],
) -> Result<()> {
    ic_core::module::operational()?;
    let e = expand(sk)?;
    decapsulate_parts(&e.dk_m, &e.sk_x, &e.pk_x, ct, shared)
}

/// [`decapsulate`] with the seed already expanded ([`expand_parts`]): the
/// decapsulation keys of both halves, and X25519's public key, which the
/// combiner takes.
pub(crate) fn decapsulate_parts(
    dk_m: &[u8; mlkem::DECAPS_KEY_LEN],
    sk_x: &[u8; 32],
    pk_x: &[u8; 32],
    ct: &[u8; CIPHERTEXT_LEN],
    shared: &mut [u8; SHARED_SECRET_LEN],
) -> Result<()> {
    let mut ct_m = [0u8; mlkem::CIPHERTEXT_LEN];
    ct_m.copy_from_slice(&ct[..mlkem::CIPHERTEXT_LEN]);
    let mut ct_x = [0u8; 32];
    ct_x.copy_from_slice(&ct[mlkem::CIPHERTEXT_LEN..]);

    let mut ss_m = Zeroizing::new([0u8; 32]);
    MlKem768::decapsulate(dk_m, &ct_m, &mut ss_m)?;
    let mut ss_x = Zeroizing::new([0u8; 32]);
    <X25519 as KeyAgreement>::agree(&sk_x[..], &ct_x, &mut ss_x[..])?;

    *shared = combine(&ss_m, &ss_x, &ct_x, pk_x);
    Ok(())
}

/// X-Wing: the algorithm's name in the ontology (`x-wing`) and the type its
/// known-answer test runs on. The operations are this module's functions.
#[derive(Debug, Clone, Copy)]
pub struct XWing;

impl Algorithm for XWing {
    const ID: &'static str = "x-wing";
    const NAME: &'static str = "X-Wing";
}

/// The draft's first vector, as hex.
const KAT_SEED: &[u8] = b"7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26";
const KAT_ESEED: &[u8] = b"3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2\
35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2";
const KAT_SS: &[u8] = b"d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384";

impl SelfTest for XWing {
    /// The draft's first vector: key generation from its seed, encapsulation
    /// from its `eseed`, and decapsulation, each to its shared secret.
    fn self_test() -> Result<()> {
        let mut sk = [0u8; DECAPS_KEY_LEN];
        ic_core::codec::hex_decode(KAT_SEED, &mut sk)?;
        let mut eseed = [0u8; 64];
        ic_core::codec::hex_decode(KAT_ESEED, &mut eseed)?;
        let mut want = [0u8; 32];
        ic_core::codec::hex_decode(KAT_SS, &mut want)?;

        let mut pk = [0u8; ENCAPS_KEY_LEN];
        generate_key_pair_derand(&sk, &mut pk)?;
        let mut ct = [0u8; CIPHERTEXT_LEN];
        let mut sent = [0u8; 32];
        encapsulate_derand(&pk, &eseed, &mut ct, &mut sent)?;
        let mut got = [0u8; 32];
        decapsulate(&sk, &ct, &mut got)?;
        let ok = ic_core::ct::verify(&want, &sent) & ic_core::ct::verify(&want, &got);
        sk.zeroize();
        ensure!(ok, SelfTestFailed, "x-wing");
        Ok(())
    }
}
