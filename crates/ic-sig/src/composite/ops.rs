//! The composite operations: deriving a public key, signing, verifying, and
//! the self-test.

use super::{p384_scalar, Composite};
use ic_core::traits::internal::{Digest, Xof};
use ic_core::traits::{RandomSource, SignatureScheme};
use ic_core::{ensure, err, Result, Zeroize, Zeroizing};

/// The prefix every message representative starts with (RFC section 2.2).
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

/// The longest representative: prefix, the longest label, the context
/// length byte, a context of 255 bytes, a 64-byte digest.
const MAX_REPRESENTATIVE: usize = 32 + 33 + 1 + 255 + 64;

/// ML-DSA-87's signature length, where the ECDSA composite's halves divide.
const ML_DSA_87_SIG: usize = ic_mldsa::sign87::SIGNATURE_LEN;

impl Composite {
    /// `M'`, written into `out`; its length.
    fn representative(
        self,
        message: &[u8],
        context: &[u8],
        out: &mut [u8; MAX_REPRESENTATIVE],
    ) -> usize {
        let label = self.label();
        let mut at = 0;
        for part in [PREFIX, label, &[context.len() as u8], context] {
            out[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        let digest = &mut out[at..at + 64];
        match self {
            Self::MlDsa44Ed25519Sha512
            | Self::MlDsa65Ed25519Sha512
            | Self::MlDsa87EcdsaP384Sha512 => {
                let mut h = ic_hash::Sha512::new();
                h.update(message);
                digest.copy_from_slice(h.finalize().as_ref());
            }
            Self::MlDsa87Ed448Shake256 => {
                let mut x = ic_hash::Shake256::default();
                x.update(message);
                x.finalize_xof(digest);
            }
        }
        at + 64
    }
}

/// Encode a composite private key from its parts: the 32-byte ML-DSA seed
/// and the traditional private key -- the EdDSA seed, or ECDSA's 48-byte
/// P-384 scalar, which is wrapped as the RFC 5915 `ECPrivateKey` that RFC
/// 10073 section 4 requires. `out` must be exactly
/// [`Composite::private_key_len`].
///
/// A scalar of zero, or at or above the group order, is refused with
/// `InvalidParameter`. The RFC forbids reusing either part in another key,
/// composite or not; that is the caller's to keep.
pub fn private_key_from_parts(
    algorithm: Composite,
    ml_dsa_seed: &[u8; 32],
    traditional: &[u8],
    out: &mut [u8],
) -> Result<()> {
    ensure!(
        out.len() == algorithm.private_key_len(),
        InvalidLength,
        "composite private key buffer"
    );
    let trad_len = algorithm.private_key_len() - 32;
    match algorithm {
        Composite::MlDsa87EcdsaP384Sha512 => {
            ensure!(
                traditional.len() == 48,
                InvalidLength,
                "p-384 private scalar"
            );
            let mut point = [0u8; 97];
            <ic_ec::p384::EcdsaP384Sha384 as SignatureScheme>::public_key(traditional, &mut point)
                .map_err(|_| err!(InvalidParameter, "p-384 private scalar out of range"))?;
            // ECPrivateKey { version 1, privateKey OCTET STRING (48),
            // [0] secp384r1 }: every length is fixed, so the DER is too.
            const HEAD: [u8; 7] = [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
            const TAIL: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
            let trad_out = &mut out[32..];
            ensure!(
                trad_out.len() == HEAD.len() + 48 + TAIL.len(),
                Internal,
                "ECPrivateKey length"
            );
            trad_out[..7].copy_from_slice(&HEAD);
            trad_out[7..55].copy_from_slice(traditional);
            trad_out[55..].copy_from_slice(&TAIL);
        }
        _ => {
            ensure!(
                traditional.len() == trad_len,
                InvalidLength,
                "eddsa private seed"
            );
            out[32..].copy_from_slice(traditional);
        }
    }
    out[..32].copy_from_slice(ml_dsa_seed);
    Ok(())
}

/// Generate a fresh composite key pair: both components from `rng`, as RFC
/// 10073 section 3.1 requires. `private_key` and `public_key` must be exactly
/// their lengths. A P-384 scalar out of range, probability about 2^-190, is
/// drawn again.
pub fn generate(
    algorithm: Composite,
    rng: &mut dyn RandomSource,
    private_key: &mut [u8],
    public_key: &mut [u8],
) -> Result<()> {
    ic_core::module::operational()?;
    ensure!(
        private_key.len() == algorithm.private_key_len()
            && public_key.len() == algorithm.public_key_len(),
        InvalidLength,
        "composite key buffers"
    );
    let mut seed = Zeroizing::new([0u8; 32]);
    rng.fill(seed.get_mut())?;
    let mut trad = Zeroizing::new([0u8; 57]);
    let trad = &mut trad.get_mut()[..match algorithm {
        Composite::MlDsa87EcdsaP384Sha512 => 48,
        _ => algorithm.private_key_len() - 32,
    }];
    let mut attempts = 0;
    loop {
        rng.fill(trad)?;
        match private_key_from_parts(algorithm, seed.get(), trad, private_key) {
            Ok(()) => break,
            Err(e) if e.kind() == ic_core::ErrorKind::InvalidParameter && attempts < 8 => {
                attempts += 1;
            }
            Err(e) => {
                private_key.zeroize();
                return Err(e);
            }
        }
    }
    if let Err(e) = public_key_of(algorithm, private_key, public_key) {
        private_key.zeroize();
        return Err(e);
    }
    Ok(())
}

/// Derive the public key of `private_key`.
pub fn public_key(algorithm: Composite, private_key: &[u8], out: &mut [u8]) -> Result<()> {
    ic_core::module::operational()?;
    public_key_of(algorithm, private_key, out)
}

fn public_key_of(algorithm: Composite, private_key: &[u8], out: &mut [u8]) -> Result<()> {
    ensure!(
        private_key.len() == algorithm.private_key_len(),
        InvalidLength,
        "composite private key"
    );
    ensure!(
        out.len() == algorithm.public_key_len(),
        InvalidLength,
        "composite public key buffer"
    );
    let seed: &[u8; 32] = private_key[..32]
        .try_into()
        .map_err(|_| err!(Internal, "seed"))?;
    let trad = &private_key[32..];
    macro_rules! go {
        ($m:ident, $trad:ty) => {
            go!($m, $trad, trad)
        };
        ($m:ident, $trad:ty, $trad_sk:expr) => {{
            use ic_mldsa::$m as m;
            let mut sk = Zeroizing::new([0u8; m::SECRET_KEY_LEN]);
            let pk: &mut [u8; m::PUBLIC_KEY_LEN] = (&mut out[..m::PUBLIC_KEY_LEN])
                .try_into()
                .map_err(|_| err!(Internal, "ml-dsa public key length"))?;
            ensure!(
                m::keygen(seed, pk, sk.get_mut()),
                Internal,
                "ml-dsa key generation failed"
            );
            <$trad as SignatureScheme>::public_key($trad_sk, &mut out[m::PUBLIC_KEY_LEN..])
        }};
    }
    match algorithm {
        Composite::MlDsa44Ed25519Sha512 => go!(sign44, ic_ec::Ed25519),
        Composite::MlDsa65Ed25519Sha512 => go!(sign, ic_ec::Ed25519),
        Composite::MlDsa87Ed448Shake256 => go!(sign87, ic_ec::Ed448),
        Composite::MlDsa87EcdsaP384Sha512 => {
            let scalar = p384_scalar(trad)?;
            go!(sign87, ic_ec::p384::EcdsaP384Sha384, scalar)
        }
    }
}

/// Sign `message` under `context`, at most 255 bytes, empty unless a
/// protocol sets one, writing the signature to the front of `signature` and
/// returning its length.
///
/// `signature` must be at least [`Composite::signature_len`] bytes; a shorter
/// buffer is refused with `InvalidLength` before anything is drawn from
/// `rng`. The three EdDSA composites write exactly that many, the ECDSA one
/// up to that many. ML-DSA's half is hedged with randomness from `rng`;
/// EdDSA's and ECDSA's are deterministic.
pub fn sign(
    algorithm: Composite,
    private_key: &[u8],
    message: &[u8],
    context: &[u8],
    rng: &mut dyn RandomSource,
    signature: &mut [u8],
) -> Result<usize> {
    ic_core::module::operational()?;
    ensure!(
        context.len() <= 255,
        InvalidParameter,
        "composite context longer than 255 bytes"
    );
    ensure!(
        private_key.len() == algorithm.private_key_len(),
        InvalidLength,
        "composite private key"
    );
    ensure!(
        signature.len() >= algorithm.signature_len(),
        InvalidLength,
        "composite signature buffer"
    );
    let seed: &[u8; 32] = private_key[..32]
        .try_into()
        .map_err(|_| err!(Internal, "seed"))?;
    let trad = &private_key[32..];
    let mut rep = [0u8; MAX_REPRESENTATIVE];
    let len = algorithm.representative(message, context, &mut rep);
    let rep = &rep[..len];
    // The ECDSA composite's private key is checked before anything is drawn
    // from `rng`, as its length was.
    let scalar = match algorithm {
        Composite::MlDsa87EcdsaP384Sha512 => Some(p384_scalar(trad)?),
        _ => None,
    };
    // Write the ML-DSA half; then `$trad` writes the other after it and
    // returns its length.
    macro_rules! go {
        ($m:ident, |$second:ident| $trad:expr) => {{
            use ic_mldsa::$m as m;
            let mut sk = Zeroizing::new([0u8; m::SECRET_KEY_LEN]);
            let mut pk = [0u8; m::PUBLIC_KEY_LEN];
            ensure!(
                m::keygen(seed, &mut pk, sk.get_mut()),
                Internal,
                "ml-dsa key generation failed"
            );
            let mut randomness = Zeroizing::new([0u8; 32]);
            rng.fill(randomness.get_mut())?;
            let (first, $second) = signature.split_at_mut(m::SIGNATURE_LEN);
            let first: &mut [u8; m::SIGNATURE_LEN] = first
                .try_into()
                .map_err(|_| err!(Internal, "ml-dsa signature length"))?;
            if !m::sign(sk.get(), rep, algorithm.label(), randomness.get(), first) {
                signature.zeroize();
                return Err(err!(Internal, "ml-dsa signing did not produce a signature"));
            }
            let second_len: Result<usize> = $trad;
            match second_len {
                Ok(n) => Ok(m::SIGNATURE_LEN + n),
                Err(e) => {
                    signature.zeroize();
                    Err(e)
                }
            }
        }};
    }
    match (algorithm, scalar) {
        (Composite::MlDsa44Ed25519Sha512, _) => go!(sign44, |second| {
            <ic_ec::Ed25519 as SignatureScheme>::sign(trad, rep, &mut second[..64]).map(|()| 64)
        }),
        (Composite::MlDsa65Ed25519Sha512, _) => go!(sign, |second| {
            <ic_ec::Ed25519 as SignatureScheme>::sign(trad, rep, &mut second[..64]).map(|()| 64)
        }),
        (Composite::MlDsa87Ed448Shake256, _) => go!(sign87, |second| {
            <ic_ec::Ed448 as SignatureScheme>::sign(trad, rep, &mut second[..114]).map(|()| 114)
        }),
        (Composite::MlDsa87EcdsaP384Sha512, Some(d)) => go!(sign87, |second| {
            // `ecdsa-with-SHA384` over M', then DER (RFC section 4).
            let mut fixed = Zeroizing::new([0u8; 96]);
            <ic_ec::p384::EcdsaP384Sha384 as SignatureScheme>::sign(d, rep, fixed.get_mut())
                .and_then(|()| ic_pkix::ecdsa_signature::to_der(fixed.get(), second))
        }),
        (Composite::MlDsa87EcdsaP384Sha512, None) => {
            Err(err!(Internal, "ecdsa composite without its scalar"))
        }
    }
}

/// Verify `signature` over `message` under `context`. `Ok(())` only if both
/// halves verify; `AuthenticationFailed` if either does not, or if the
/// signature or the key is not exactly its algorithm's length.
///
/// With `std`, the ML-DSA half holds its matrix on the heap;
/// [`verify_streamed`] does not.
pub fn verify(
    algorithm: Composite,
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<()> {
    verify_by::<false>(algorithm, public_key, message, context, signature)
}

/// [`verify`], allocating nothing, in every build: the same arguments and
/// the same result. The ML-DSA half verifies through `ic_mldsa`'s
/// `verify_streamed`; the EdDSA or ECDSA half, the representative and the
/// length checks are [`verify`]'s own code, and allocate nothing.
pub fn verify_streamed(
    algorithm: Composite,
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<()> {
    verify_by::<true>(algorithm, public_key, message, context, signature)
}

/// [`verify`] and [`verify_streamed`]: `STREAMED` picks the ML-DSA half's
/// verifier and nothing else.
fn verify_by<const STREAMED: bool>(
    algorithm: Composite,
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<()> {
    ic_core::module::operational()?;
    ensure!(
        context.len() <= 255,
        InvalidParameter,
        "composite context longer than 255 bytes"
    );
    let failed = || err!(AuthenticationFailed, "signature did not verify");
    // Exact for EdDSA. For ECDSA, an ML-DSA-87 signature and then a DER
    // signature, which `ic_pkix` reads strictly, of at most 104 bytes.
    let length_ok = match algorithm {
        Composite::MlDsa87EcdsaP384Sha512 => {
            signature.len() > ML_DSA_87_SIG && signature.len() <= algorithm.signature_len()
        }
        _ => signature.len() == algorithm.signature_len(),
    };
    if public_key.len() != algorithm.public_key_len() || !length_ok {
        return Err(failed());
    }
    let mut rep = [0u8; MAX_REPRESENTATIVE];
    let len = algorithm.representative(message, context, &mut rep);
    let rep = &rep[..len];
    macro_rules! go {
        ($m:ident, |$trad_pk:ident, $trad_sig:ident| $trad:expr) => {{
            use ic_mldsa::$m as m;
            let (pk, $trad_pk) = public_key.split_at(m::PUBLIC_KEY_LEN);
            let (sig, $trad_sig) = signature.split_at(m::SIGNATURE_LEN);
            let pk: &[u8; m::PUBLIC_KEY_LEN] = pk.try_into().map_err(|_| failed())?;
            let sig: &[u8; m::SIGNATURE_LEN] = sig.try_into().map_err(|_| failed())?;
            // Both are checked whatever the first says; nothing here is secret.
            let ml_dsa = if STREAMED {
                m::verify_streamed(pk, rep, algorithm.label(), sig)
            } else {
                m::verify(pk, rep, algorithm.label(), sig)
            };
            let trad: bool = $trad;
            ensure!(
                ml_dsa && trad,
                AuthenticationFailed,
                "signature did not verify"
            );
            Ok(())
        }};
    }
    match algorithm {
        Composite::MlDsa44Ed25519Sha512 => go!(sign44, |pk, sig| {
            <ic_ec::Ed25519 as SignatureScheme>::verify(pk, rep, sig).is_ok()
        }),
        Composite::MlDsa65Ed25519Sha512 => go!(sign, |pk, sig| {
            <ic_ec::Ed25519 as SignatureScheme>::verify(pk, rep, sig).is_ok()
        }),
        Composite::MlDsa87Ed448Shake256 => go!(sign87, |pk, sig| {
            <ic_ec::Ed448 as SignatureScheme>::verify(pk, rep, sig).is_ok()
        }),
        Composite::MlDsa87EcdsaP384Sha512 => go!(sign87, |pk, sig| {
            let mut fixed = [0u8; 96];
            ic_pkix::ecdsa_signature::from_der(sig, &mut fixed).is_ok()
                && <ic_ec::p384::EcdsaP384Sha384 as SignatureScheme>::verify(pk, rep, &fixed)
                    .is_ok()
        }),
    }
}

/// A fixed source of "randomness", for the self-test's round trip only.
struct Fixed;

impl RandomSource for Fixed {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        out.fill(0x5a);
        Ok(())
    }
}

/// The known-answer test for one composite.
///
/// The private key of the Appendix E vector -- RFC 10073's, the same bytes
/// as draft-19's -- must derive its public key, compared by SHA-256 rather
/// than embedded whole: the digest was taken of that key by
/// `scripts/gen_composite_sig_vectors.py`'s output, and the test in
/// `ironcrypto/tests/composite_sig.rs` compares the whole key.
/// Then a signature made here must verify, and fail once corrupted.
pub fn self_test(algorithm: Composite) -> Result<()> {
    // RFC 10073, Appendix E, the same values as draft-19's: `sk`, and
    // SHA-256 of `pk`.
    let (sk_hex, pk_digest_hex): (&[u8], &[u8; 64]) = match algorithm {
        Composite::MlDsa44Ed25519Sha512 => (
            &b"01d8df59152d8a44e39a25e6775ef18a0044b20e58c2c4346ac37c27d152176c5bea6c2454617bfb48479eb8b13b711a98116b73f7ecac30faf1dd9b4fa17d68"[..],
            b"aae6461ff512086b9908abcd71c671bbe54085efdaafcb02608346862392e15b",
        ),
        Composite::MlDsa65Ed25519Sha512 => (
            &b"23a578205289555e65ddf567601cb4715fb593a7796a8f71d668c3bca876d93760e9741f5fb8a68b3c490b93e4aa0e5d82206ef3b8e2242e1bcf4729f2e146aa"[..],
            b"10775911b6c3c2dbf3c98485be51c5cc2c1b9ca5d2047a7faedab1d6cd573c27",
        ),
        Composite::MlDsa87Ed448Shake256 => (
            &b"72fa1d691964729c9a94af91f6ba94483f7908d6cb79d190fe5b3dbb9b15a3d7c9135c4a75afa6b08928660ed66480121065b529fb9e1f02b1fe2e86de38889dd721c4e975dadec088868cba9684819b6778c1dfb8f2a51606"[..],
            b"0d84a7cf45eed8069156edbf5dc81cdefc4fb77bc8b62ad7a32a1c655b060208",
        ),
        Composite::MlDsa87EcdsaP384Sha512 => (
            &b"c820546550a403a52225825d612f205ec4501276cf1996efbd541679613d5283303e0201010430482985a168faf19aff28218f87f5bdc90c22bf4fd26b41c8a8a858740d12e4db782a0f858dc6468d424d2b7692c6d18fa00706052b81040022"[..],
            b"f5736b5f8dd94841eea0edac1781ea5dbd4086e85544a8d63e73504c2b7507ac",
        ),
    };
    let mut sk = Zeroizing::new([0u8; 96]);
    let sk = &mut sk.get_mut()[..algorithm.private_key_len()];
    ic_core::codec::hex_decode(sk_hex, sk)?;
    let mut want = [0u8; 32];
    ic_core::codec::hex_decode(pk_digest_hex, &mut want)?;

    let mut pk = [0u8; 2689];
    let pk = &mut pk[..algorithm.public_key_len()];
    public_key(algorithm, sk, pk)?;
    let mut h = ic_hash::Sha256::new();
    h.update(pk);
    ensure!(
        ic_core::ct::verify(&want, h.finalize().as_ref()),
        SelfTestFailed,
        "composite public key"
    );

    let mut sig = [0u8; 4741];
    let n = sign(algorithm, sk, b"self-test", b"", &mut Fixed, &mut sig)?;
    let sig = &mut sig[..n];
    verify(algorithm, pk, b"self-test", b"", sig)?;
    sig[0] ^= 1;
    ensure!(
        verify(algorithm, pk, b"self-test", b"", sig).is_err(),
        SelfTestFailed,
        "composite accepted a corrupted signature"
    );
    Ok(())
}
