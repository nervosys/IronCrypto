//! The operations behind the C entry points, over slices.
//!
//! Each checks its lengths first, explicitly, and reports a wrong one as
//! [`IC_ERR_LENGTH`]; the conversions to fixed-size arrays that follow are
//! then infallible, and report [`IC_ERR_INTERNAL`] if one ever failed rather
//! than unwrapping. Every call into IronCrypto is the ordinary API another
//! Rust caller would use.

#[cfg(not(ic_approved_only))]
use crate::{
    IC_COMPOSITE_MAX_SIGNATURE_LEN, IC_COMPOSITE_PRIVATE_KEY_LEN, IC_COMPOSITE_PUBLIC_KEY_LEN,
};
use crate::{
    IC_ERR_INTERNAL, IC_ERR_INVALID, IC_ERR_LENGTH, IC_ERR_MODULE, IC_ERR_RANDOM, IC_ERR_REFUSED,
    IC_ERR_UNSUPPORTED, IC_ERR_VERIFY, IC_MAX_CONTEXT_LEN, IC_MLDSA87_PUBLIC_KEY_LEN,
    IC_MLDSA87_SECRET_KEY_LEN, IC_MLDSA87_SEED_LEN, IC_MLDSA87_SIGNATURE_LEN,
    IC_P384_PUBLIC_KEY_COMPRESSED_LEN, IC_P384_PUBLIC_KEY_LEN, IC_P384_SCALAR_LEN,
    IC_P384_SIGNATURE_LEN, IC_SEED_LEN, IC_SIGN_DETERMINISTIC, IC_SIGN_HEDGED,
};
#[cfg(not(feature = "std"))]
use ic_core::traits::RandomSource;
use ic_core::traits::SignatureScheme;
use ic_core::{ErrorKind, Zeroize, Zeroizing};
use ic_ec::p384::EcdsaP384Sha384;
use ic_mldsa::sign87;

type Res<T = ()> = Result<T, i32>;

/// The status for an IronCrypto error.
fn code(e: ic_core::Error) -> i32 {
    match e.kind() {
        ErrorKind::InvalidLength => IC_ERR_LENGTH,
        ErrorKind::InvalidParameter | ErrorKind::MalformedEncoding => IC_ERR_INVALID,
        ErrorKind::AuthenticationFailed => IC_ERR_VERIFY,
        ErrorKind::EntropyFailure => IC_ERR_RANDOM,
        ErrorKind::Unsupported => IC_ERR_UNSUPPORTED,
        ErrorKind::SelfTestFailed | ErrorKind::ModuleErrorState => IC_ERR_MODULE,
        ErrorKind::NotApprovedInFipsMode | ErrorKind::AssumptionDisabled => IC_ERR_REFUSED,
        _ => IC_ERR_INTERNAL,
    }
}

/// Refuse a length other than `want`.
fn len(buf: &[u8], want: usize) -> Res {
    if buf.len() == want {
        Ok(())
    } else {
        Err(IC_ERR_LENGTH)
    }
}

/// A slice as an array, once its length has been checked.
fn array<const N: usize>(buf: &[u8]) -> Res<&[u8; N]> {
    buf.try_into().map_err(|_| IC_ERR_INTERNAL)
}

/// A mutable slice as an array, once its length has been checked.
fn array_mut<const N: usize>(buf: &mut [u8]) -> Res<&mut [u8; N]> {
    buf.try_into().map_err(|_| IC_ERR_INTERNAL)
}

fn context(ctx: &[u8]) -> Res {
    if ctx.len() > IC_MAX_CONTEXT_LEN {
        Err(IC_ERR_INVALID)
    } else {
        Ok(())
    }
}

/// Zero every output if `r` failed, so that no partial result or secret is
/// left behind for a caller who ignores the status.
fn wipe_on_error<T>(r: Res<T>, outputs: &mut [&mut [u8]]) -> Res<T> {
    if r.is_err() {
        for out in outputs.iter_mut() {
            out.zeroize();
        }
    }
    r
}

/// The generator behind every draw: `ic_drbg::Rng`, seeded from the
/// operating system.
#[cfg(feature = "std")]
type Os = ic_drbg::Rng;

/// Without `std` there is no operating-system seed, so nothing to draw from.
/// This type has no values: `rng` cannot return one, and the calls that
/// need randomness -- generation, hedged and composite signing -- return
/// `IC_ERR_UNSUPPORTED`. Deterministic signing, key derivation from a
/// caller's seed and verification still work.
#[cfg(not(feature = "std"))]
enum Os {}

#[cfg(not(feature = "std"))]
impl RandomSource for Os {
    fn fill(&mut self, _: &mut [u8]) -> ic_core::Result<()> {
        match *self {}
    }
}

/// A generator seeded from the operating system.
fn rng() -> Res<Os> {
    #[cfg(feature = "std")]
    {
        ic_drbg::Rng::from_os().map_err(code)
    }
    #[cfg(not(feature = "std"))]
    {
        Err(IC_ERR_UNSUPPORTED)
    }
}

/// ML-DSA's 32 bytes of signing randomness: fresh, or zero for the
/// deterministic variant.
fn signing_randomness(flags: u32) -> Res<Zeroizing<[u8; 32]>> {
    let mut rnd = Zeroizing::new([0u8; 32]);
    match flags {
        IC_SIGN_HEDGED => rng()?.fill(rnd.get_mut()).map_err(code)?,
        IC_SIGN_DETERMINISTIC => {}
        _ => return Err(IC_ERR_INVALID),
    }
    Ok(rnd)
}

pub(crate) fn random_seed(out: &mut [u8]) -> Res {
    let r = len(out, IC_SEED_LEN).and_then(|()| rng()?.fill(out).map_err(code));
    wipe_on_error(r, &mut [out])
}

// -- ML-DSA-87 -------------------------------------------------------------------

/// The expanded key of `seed`, and its public key into `pk`.
fn mldsa87_expand(
    seed: &[u8; IC_MLDSA87_SEED_LEN],
    pk: &mut [u8; IC_MLDSA87_PUBLIC_KEY_LEN],
) -> Res<Zeroizing<[u8; IC_MLDSA87_SECRET_KEY_LEN]>> {
    let mut sk = Zeroizing::new([0u8; IC_MLDSA87_SECRET_KEY_LEN]);
    if sign87::keygen(seed, pk, sk.get_mut()) {
        Ok(sk)
    } else if ic_core::module::in_error_state() {
        Err(IC_ERR_MODULE)
    } else {
        // The pairwise consistency test failed: a library bug.
        Err(IC_ERR_INTERNAL)
    }
}

pub(crate) fn mldsa87_keypair(seed: &[u8], pk: &mut [u8], sk: &mut [u8]) -> Res {
    fn go(seed: &[u8], pk: &mut [u8], sk: &mut [u8]) -> Res {
        len(seed, IC_MLDSA87_SEED_LEN)?;
        len(pk, IC_MLDSA87_PUBLIC_KEY_LEN)?;
        len(sk, IC_MLDSA87_SECRET_KEY_LEN)?;
        let expanded = mldsa87_expand(array(seed)?, array_mut(pk)?)?;
        sk.copy_from_slice(expanded.get());
        Ok(())
    }
    let r = go(seed, pk, sk);
    wipe_on_error(r, &mut [pk, sk])
}

pub(crate) fn mldsa87_public_key(seed: &[u8], pk: &mut [u8]) -> Res {
    fn go(seed: &[u8], pk: &mut [u8]) -> Res {
        len(seed, IC_MLDSA87_SEED_LEN)?;
        len(pk, IC_MLDSA87_PUBLIC_KEY_LEN)?;
        mldsa87_expand(array(seed)?, array_mut(pk)?).map(drop)
    }
    let r = go(seed, pk);
    wipe_on_error(r, &mut [pk])
}

/// Sign with an expanded key; lengths of `sk` and `sig` already checked.
fn mldsa87_sign_with(
    sk: &[u8; IC_MLDSA87_SECRET_KEY_LEN],
    msg: &[u8],
    ctx: &[u8],
    flags: u32,
    sig: &mut [u8],
) -> Res {
    let rnd = signing_randomness(flags)?;
    if sign87::sign(sk, msg, ctx, rnd.get(), array_mut(sig)?) {
        Ok(())
    } else if ic_core::module::in_error_state() {
        Err(IC_ERR_MODULE)
    } else {
        // The context was checked, so the key is malformed: a coefficient
        // of s1 or s2 outside [-eta, eta].
        Err(IC_ERR_INVALID)
    }
}

pub(crate) fn mldsa87_sign_seed(
    seed: &[u8],
    msg: &[u8],
    ctx: &[u8],
    flags: u32,
    sig: &mut [u8],
) -> Res {
    fn go(seed: &[u8], msg: &[u8], ctx: &[u8], flags: u32, sig: &mut [u8]) -> Res {
        len(seed, IC_MLDSA87_SEED_LEN)?;
        len(sig, IC_MLDSA87_SIGNATURE_LEN)?;
        context(ctx)?;
        let mut pk = [0u8; IC_MLDSA87_PUBLIC_KEY_LEN];
        let sk = mldsa87_expand(array(seed)?, &mut pk)?;
        mldsa87_sign_with(sk.get(), msg, ctx, flags, sig)
    }
    let r = go(seed, msg, ctx, flags, sig);
    wipe_on_error(r, &mut [sig])
}

pub(crate) fn mldsa87_sign_expanded(
    sk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    flags: u32,
    sig: &mut [u8],
) -> Res {
    fn go(sk: &[u8], msg: &[u8], ctx: &[u8], flags: u32, sig: &mut [u8]) -> Res {
        len(sk, IC_MLDSA87_SECRET_KEY_LEN)?;
        len(sig, IC_MLDSA87_SIGNATURE_LEN)?;
        context(ctx)?;
        mldsa87_sign_with(array(sk)?, msg, ctx, flags, sig)
    }
    let r = go(sk, msg, ctx, flags, sig);
    wipe_on_error(r, &mut [sig])
}

pub(crate) fn mldsa87_verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Res {
    len(pk, IC_MLDSA87_PUBLIC_KEY_LEN)?;
    len(sig, IC_MLDSA87_SIGNATURE_LEN)?;
    context(ctx)?;
    if sign87::verify(array(pk)?, msg, ctx, array(sig)?) {
        Ok(())
    } else if ic_core::module::in_error_state() {
        Err(IC_ERR_MODULE)
    } else {
        Err(IC_ERR_VERIFY)
    }
}

// -- ECDSA P-384 -------------------------------------------------------------------

pub(crate) fn p384_generate(scalar: &mut [u8], pk: &mut [u8]) -> Res {
    fn go(scalar: &mut [u8], pk: &mut [u8]) -> Res {
        len(scalar, IC_P384_SCALAR_LEN)?;
        len(pk, IC_P384_PUBLIC_KEY_LEN)?;
        let mut rng = rng()?;
        // ic_sig::composite::generate's rule: draw 48 bytes and take them as
        // the scalar if they lie in [1, n-1], else draw again. A redraw has
        // probability about 2^-190, so eight attempts that all fail mean
        // the source is broken, not unlucky.
        for _ in 0..8 {
            rng.fill(scalar).map_err(code)?;
            match <EcdsaP384Sha384 as SignatureScheme>::public_key(scalar, pk) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == ErrorKind::InvalidParameter => continue,
                Err(e) => return Err(code(e)),
            }
        }
        Err(IC_ERR_RANDOM)
    }
    let r = go(scalar, pk);
    wipe_on_error(r, &mut [scalar, pk])
}

pub(crate) fn p384_public_key(scalar: &[u8], pk: &mut [u8], compressed: bool) -> Res {
    fn go(scalar: &[u8], pk: &mut [u8], compressed: bool) -> Res {
        len(scalar, IC_P384_SCALAR_LEN)?;
        if compressed {
            len(pk, IC_P384_PUBLIC_KEY_COMPRESSED_LEN)?;
            EcdsaP384Sha384::public_key_compressed(scalar, pk).map_err(code)
        } else {
            len(pk, IC_P384_PUBLIC_KEY_LEN)?;
            <EcdsaP384Sha384 as SignatureScheme>::public_key(scalar, pk).map_err(code)
        }
    }
    let r = go(scalar, pk, compressed);
    wipe_on_error(r, &mut [pk])
}

/// Sign; lengths not yet checked.
fn p384_sign_into(scalar: &[u8], msg: &[u8], sig: &mut [u8]) -> Res {
    len(scalar, IC_P384_SCALAR_LEN)?;
    len(sig, IC_P384_SIGNATURE_LEN)?;
    <EcdsaP384Sha384 as SignatureScheme>::sign(scalar, msg, sig).map_err(code)?;
    // Low-s, as the ontology's `ecdsa-is-malleable` constraint asks, so that
    // a signature here has one form.
    EcdsaP384Sha384::normalize_s(sig).map_err(code)
}

pub(crate) fn p384_sign(scalar: &[u8], msg: &[u8], sig: &mut [u8]) -> Res {
    let r = p384_sign_into(scalar, msg, sig);
    wipe_on_error(r, &mut [sig])
}

/// Verify; any failure past the length checks is a rejection.
fn p384_check(pk: &[u8], msg: &[u8], sig: &[u8]) -> Res {
    if pk.len() != IC_P384_PUBLIC_KEY_LEN && pk.len() != IC_P384_PUBLIC_KEY_COMPRESSED_LEN {
        return Err(IC_ERR_LENGTH);
    }
    len(sig, IC_P384_SIGNATURE_LEN)?;
    match <EcdsaP384Sha384 as SignatureScheme>::verify(pk, msg, sig) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::ModuleErrorState => Err(IC_ERR_MODULE),
        Err(_) => Err(IC_ERR_VERIFY),
    }
}

pub(crate) fn p384_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Res {
    p384_check(pk, msg, sig)
}

// -- Side by side ----------------------------------------------------------------

pub(crate) fn pair_sign(
    seed: &[u8],
    scalar: &[u8],
    msg: &[u8],
    ctx: &[u8],
    flags: u32,
    mldsa_sig: &mut [u8],
    p384_sig: &mut [u8],
) -> Res {
    fn go(
        seed: &[u8],
        scalar: &[u8],
        msg: &[u8],
        ctx: &[u8],
        flags: u32,
        mldsa_sig: &mut [u8],
        p384_sig: &mut [u8],
    ) -> Res {
        // Every length before any signing, so that a bad P-384 buffer is
        // not found after the ML-DSA work.
        len(seed, IC_MLDSA87_SEED_LEN)?;
        len(scalar, IC_P384_SCALAR_LEN)?;
        len(mldsa_sig, IC_MLDSA87_SIGNATURE_LEN)?;
        len(p384_sig, IC_P384_SIGNATURE_LEN)?;
        context(ctx)?;
        p384_sign_into(scalar, msg, p384_sig)?;
        mldsa87_sign_seed(seed, msg, ctx, flags, mldsa_sig)
    }
    let r = go(seed, scalar, msg, ctx, flags, mldsa_sig, p384_sig);
    wipe_on_error(r, &mut [mldsa_sig, p384_sig])
}

pub(crate) fn pair_verify(
    mldsa_pk: &[u8],
    p384_pk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    mldsa_sig: &[u8],
    p384_sig: &[u8],
) -> Res {
    // Lengths first, so a malformed call is reported as one rather than as
    // a failed verification.
    len(mldsa_pk, IC_MLDSA87_PUBLIC_KEY_LEN)?;
    len(mldsa_sig, IC_MLDSA87_SIGNATURE_LEN)?;
    if p384_pk.len() != IC_P384_PUBLIC_KEY_LEN && p384_pk.len() != IC_P384_PUBLIC_KEY_COMPRESSED_LEN
    {
        return Err(IC_ERR_LENGTH);
    }
    len(p384_sig, IC_P384_SIGNATURE_LEN)?;
    context(ctx)?;
    // Both, whatever the first says: nothing here is secret, and a caller
    // learns only that the pair failed.
    let mldsa = mldsa87_verify(mldsa_pk, msg, ctx, mldsa_sig);
    let p384 = p384_check(p384_pk, msg, p384_sig);
    match (mldsa, p384) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(IC_ERR_MODULE), _) | (_, Err(IC_ERR_MODULE)) => Err(IC_ERR_MODULE),
        _ => Err(IC_ERR_VERIFY),
    }
}

// -- Composite -------------------------------------------------------------------

#[cfg(not(ic_approved_only))]
mod composite_ops {
    use super::*;
    use ic_sig::composite::{self, Composite};

    const ALG: Composite = Composite::MlDsa87EcdsaP384Sha512;

    pub(crate) fn generate(sk: &mut [u8], pk: &mut [u8]) -> Res {
        fn go(sk: &mut [u8], pk: &mut [u8]) -> Res {
            len(sk, IC_COMPOSITE_PRIVATE_KEY_LEN)?;
            len(pk, IC_COMPOSITE_PUBLIC_KEY_LEN)?;
            let mut rng = rng()?;
            composite::generate(ALG, &mut rng, sk, pk).map_err(code)
        }
        let r = go(sk, pk);
        wipe_on_error(r, &mut [sk, pk])
    }

    pub(crate) fn public_key(sk: &[u8], pk: &mut [u8]) -> Res {
        fn go(sk: &[u8], pk: &mut [u8]) -> Res {
            len(sk, IC_COMPOSITE_PRIVATE_KEY_LEN)?;
            len(pk, IC_COMPOSITE_PUBLIC_KEY_LEN)?;
            composite::public_key(ALG, sk, pk).map_err(code)
        }
        let r = go(sk, pk);
        wipe_on_error(r, &mut [pk])
    }

    pub(crate) fn sign(sk: &[u8], msg: &[u8], ctx: &[u8], sig: &mut [u8]) -> Res<usize> {
        fn go(sk: &[u8], msg: &[u8], ctx: &[u8], sig: &mut [u8]) -> Res<usize> {
            len(sk, IC_COMPOSITE_PRIVATE_KEY_LEN)?;
            if sig.len() < IC_COMPOSITE_MAX_SIGNATURE_LEN {
                return Err(IC_ERR_LENGTH);
            }
            context(ctx)?;
            let mut rng = rng()?;
            composite::sign(ALG, sk, msg, ctx, &mut rng, sig).map_err(code)
        }
        let r = go(sk, msg, ctx, sig);
        wipe_on_error(r, &mut [sig])
    }

    pub(crate) fn verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Res {
        len(pk, IC_COMPOSITE_PUBLIC_KEY_LEN)?;
        // An ML-DSA-87 signature and then a DER signature of at most 104
        // bytes: anything outside that is malformed, not merely false.
        if sig.len() <= IC_MLDSA87_SIGNATURE_LEN || sig.len() > IC_COMPOSITE_MAX_SIGNATURE_LEN {
            return Err(IC_ERR_LENGTH);
        }
        context(ctx)?;
        match composite::verify(ALG, pk, msg, ctx, sig) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::ModuleErrorState => Err(IC_ERR_MODULE),
            Err(_) => Err(IC_ERR_VERIFY),
        }
    }
}

#[cfg(not(ic_approved_only))]
pub(crate) use composite_ops::{
    generate as composite_generate, public_key as composite_public_key, sign as composite_sign,
    verify as composite_verify,
};

// The composite is compiled out of an approved-only build (see
// ic_sig::composite): its parts are approved, the construction is a draft.
#[cfg(ic_approved_only)]
pub(crate) fn composite_generate(sk: &mut [u8], pk: &mut [u8]) -> Res {
    wipe_on_error(Err(IC_ERR_UNSUPPORTED), &mut [sk, pk])
}

#[cfg(ic_approved_only)]
pub(crate) fn composite_public_key(_sk: &[u8], pk: &mut [u8]) -> Res {
    wipe_on_error(Err(IC_ERR_UNSUPPORTED), &mut [pk])
}

#[cfg(ic_approved_only)]
pub(crate) fn composite_sign(_sk: &[u8], _msg: &[u8], _ctx: &[u8], sig: &mut [u8]) -> Res<usize> {
    wipe_on_error(Err(IC_ERR_UNSUPPORTED), &mut [sig])
}

#[cfg(ic_approved_only)]
pub(crate) fn composite_verify(_pk: &[u8], _msg: &[u8], _ctx: &[u8], _sig: &[u8]) -> Res {
    Err(IC_ERR_UNSUPPORTED)
}
