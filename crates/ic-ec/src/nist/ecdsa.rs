//! FIPS 186-5 ECDSA over the NIST prime curves, with RFC 6979 nonces.
//!
//! # Deterministic nonces
//!
//! ECDSA's notorious failure mode is the signing nonce `k`: reuse it across two
//! signatures, or let an attacker predict a few bits, and the private key falls
//! out by simple algebra. This has broken real systems repeatedly (the PS3, and
//! several Bitcoin wallets).
//!
//! Signing here derives `k` deterministically from the private key and the
//! message, per [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979). There is no
//! RNG in the signing path, so there is no entropy failure that can produce a
//! repeated nonce — the same class of protection Ed25519 gets by construction.
//! It also makes signatures reproducible, which is why the RFC's published
//! vectors serve as known-answer tests for the whole stack beneath.
//!
//! # Pairing a curve with a hash
//!
//! Each instantiation fixes the hash at the curve's security level: SHA-256
//! with P-256, SHA-384 with P-384. For both, the hash output and the group
//! order are the same width, so RFC 6979's bit-length juggling collapses to a
//! straight reduction.

use super::arith::{Field, Wiped};
use super::point::{AffinePoint, Curve, Point};
use ic_core::traits::internal::Digest;
use ic_core::traits::internal::Mac;
use ic_core::traits::RandomSource;
use ic_core::{ensure, Result, Zeroize};

/// A curve paired with the hash and MAC its signatures use.
pub trait EcdsaCurve: Curve + crate::nist::gentable::HasGeneratorTable {
    /// The message digest, at the curve's security level.
    type Digest: Digest;
    /// HMAC over the same digest, for RFC 6979. `Clone`, so a key set up
    /// once serves the two MACs RFC 6979 computes under each `K`.
    type Hmac: Mac + Clone;
}

/// Bytes of stack below `public_key` and `public_key_compressed` scrubbed on
/// return, in hosted builds (`ic_core::stack_scrub`), for a curve of at most
/// 256 bits; the same multiplication as ECDH's, and the same sizes. The
/// deepest secret-dependent byte measured below the caller on x86-64, on
/// every P-256 path, secp256k1 and brainpoolP256r1, was 10575 bytes; 16 KiB
/// clears it (docs/CONSTANT_TIME.md, "Stack scrubbing after the other
/// elliptic-curve operations").
/// Debug builds (`debug_assertions`, unoptimised by default) scrub 32 KiB
/// instead, to match their larger frames (docs/CONSTANT_TIME.md, "Debug
/// builds scrub deeper").
#[cfg(all(feature = "std", not(debug_assertions)))]
const STACK_SCRUB_KEY_256: usize = 16384;
#[cfg(all(feature = "std", debug_assertions))]
const STACK_SCRUB_KEY_256: usize = 32768;

/// As [`STACK_SCRUB_KEY_256`], for the wider curves. The deepest byte
/// measured was 19951, on P-384; 32 KiB clears it.
#[cfg(feature = "std")]
const STACK_SCRUB_KEY_WIDE: usize = 32768;

/// Bytes of stack below `sign` scrubbed on return, in hosted builds, for a
/// curve of at most 256 bits. The deepest secret-dependent byte measured was
/// 11439 bytes, on P-256 with 32-bit limbs (13487 before `rfc6979_nonce`
/// had a frame of its own); 8 KiB does not clear it and 16 KiB does.
/// Debug builds (`debug_assertions`, unoptimised by default) scrub 32 KiB
/// instead, to match their larger frames (docs/CONSTANT_TIME.md, "Debug
/// builds scrub deeper").
#[cfg(all(feature = "std", not(debug_assertions)))]
const STACK_SCRUB_SIGN_256: usize = 16384;
#[cfg(all(feature = "std", debug_assertions))]
const STACK_SCRUB_SIGN_256: usize = 32768;

/// As [`STACK_SCRUB_SIGN_256`], for the wider curves. The deepest byte
/// measured was 21535, on P-384 (20463 to 21535 across its paths; P-521
/// and the Brainpool curves 11847 to 12951); 24 KiB leaves 1825 to 2920
/// secret-dependent bytes and 32 KiB clears them. It was 41359 and 64 KiB
/// while the RFC 6979 HMAC states sat in signing's frame, above the
/// multiplication (`rfc6979_nonce`).
/// Debug builds (`debug_assertions`, unoptimised by default) scrub 48 KiB
/// instead, to match their larger frames (docs/CONSTANT_TIME.md, "Debug
/// builds scrub deeper").
#[cfg(all(feature = "std", not(debug_assertions)))]
const STACK_SCRUB_SIGN_WIDE: usize = 32768;
#[cfg(all(feature = "std", debug_assertions))]
const STACK_SCRUB_SIGN_WIDE: usize = 49152;

/// Overwrite the dead frames a public-key derivation left, sized for `C`,
/// in hosted builds; nothing without `std`. The branch is on a constant and
/// folds away.
#[inline(always)]
fn scrub_key_stack<C: Curve>() {
    #[cfg(feature = "std")]
    if C::SCALAR_BYTES <= 32 {
        ic_core::stack_scrub::<STACK_SCRUB_KEY_256>();
    } else {
        ic_core::stack_scrub::<STACK_SCRUB_KEY_WIDE>();
    }
}

/// As [`scrub_key_stack`], after a signature.
#[inline(always)]
fn scrub_sign_stack<C: Curve>() {
    #[cfg(feature = "std")]
    if C::SCALAR_BYTES <= 32 {
        ic_core::stack_scrub::<STACK_SCRUB_SIGN_256>();
    } else {
        ic_core::stack_scrub::<STACK_SCRUB_SIGN_WIDE>();
    }
}

/// Widest scalar this module handles, for stack buffers.
const MAX_SCALAR: usize = 66;

/// Widest `T` accumulator RFC 6979 can need, in bytes.
///
/// `T` grows by one HMAC output per round until it covers `qlen` bits. The
/// worst case here is P-521: HMAC-SHA-512 gives 512 bits a round and the order
/// is 521, so it takes two rounds and 128 bytes.
const MAX_T: usize = 128;

/// RFC 6979 `bits2int`: keep the leftmost `order_bits` bits of `t`.
///
/// When `t` is at least as wide as the order, that means taking the first
/// `ceil(order_bits / 8)` bytes and shifting right by however many bits the
/// byte boundary overshot. For P-256 and P-384 the overshoot is zero and this
/// is a straight copy; for P-521 it is seven bits, and skipping the shift would
/// produce nonces that are wrong by a factor of 128 — which still verifies
/// against itself and against nothing else.
fn bits2int(t: &[u8], order_bits: usize, out: &mut [u8]) {
    let m = order_bits.div_ceil(8);
    let shift = m * 8 - order_bits;
    for i in 0..m {
        let hi = if i == 0 { 0 } else { t[i - 1] };
        let carry = if shift == 0 { 0 } else { hi << (8 - shift) };
        out[i] = (t[i] >> shift) | carry;
    }
}

/// Derive the RFC 6979 nonce for a given attempt.
///
/// The `K`/`V` state machine is run from scratch and advanced `attempt` times,
/// so a rejected candidate (`r == 0` or `s == 0`) moves to the next one exactly
/// as the RFC specifies. Those rejections have negligible probability, so the
/// loop exists for correctness rather than speed.
///
/// Never inlined, so that its HMAC state is popped before the scalar
/// multiplication runs, rather than held in `sign`'s frame above it; and
/// holding one keyed state, with each MAC's working copy in [`hmac`]'s
/// frame and each new key's in [`rekey`]'s. Inlined and written out, a
/// state per MAC, they made `sign`'s frame about 21.7 KiB on P-384 (x86-64
/// and Cortex-M4 release builds alike), stacked on top of the
/// multiplication (docs/CONSTANT_TIME.md, "ECDSA signing's stack depth and
/// the NIST scalars without `std`").
#[inline(never)]
fn rfc6979_nonce<C: EcdsaCurve>(
    private_key: &[u8],
    h1: &[u8],
    attempt: usize,
) -> Result<C::Scalar> {
    let n = C::SCALAR_BYTES;
    ensure!(n <= MAX_SCALAR, InvalidParameter, "scalar too wide");

    // bits2octets(h1): reduce the hash modulo n, then re-encode.
    let e = C::scalar_reduce_slice(h1);
    let e_octets = e.to_bytes();
    let e_octets = e_octets.as_ref();

    let tag_len = <C::Hmac as Mac>::TAG_LEN;
    let mut v_buf = [0x01u8; MAX_SCALAR];
    let mut k_buf = [0x00u8; MAX_SCALAR];
    let v = &mut v_buf[..tag_len];
    let k = &mut k_buf[..tag_len];

    // Each K is used for two MACs in a row: V = HMAC_K(V), then the next K
    // or a block of T. Its key setup -- two compressions -- is done once
    // and the keyed state cloned for each (`hmac`). This frame holds that
    // one keyed state; each clone, and each new key's setup (`rekey`), is
    // in a frame of its own that is popped when it returns. The first key
    // is public (all zeros); it is keyed in place anyway, where every later
    // key replaces it (`rekey`), and the slot's state is wiped as it drops.
    let mut slot = None;
    let keyed = C::Hmac::new_in(&mut slot, k)?;
    // Each V is a MAC of the last, so its tag goes here first; wiped with
    // the rest on the way out. Every K and V is enough, with the message, to
    // derive the nonce and so the key.
    let mut tag_buf = [0u8; MAX_SCALAR];
    let tag = &mut tag_buf[..tag_len];

    // K = HMAC_K(V || 0x00 || int2octets(x) || bits2octets(h1))
    hmac(keyed, &[v, &[0x00], private_key, e_octets], k);
    rekey(keyed, k)?;
    hmac(keyed, &[v], tag);
    v.copy_from_slice(tag);

    // K = HMAC_K(V || 0x01 || int2octets(x) || bits2octets(h1))
    hmac(keyed, &[v, &[0x01], private_key, e_octets], k);
    rekey(keyed, k)?;
    hmac(keyed, &[v], tag);
    v.copy_from_slice(tag);

    let mut found = 0usize;
    let mut t_buf = [0u8; MAX_T];
    let mut candidate_buf = [0u8; MAX_SCALAR];

    // Bounded so a pathological key cannot spin forever.
    for _ in 0..(attempt + 1) * 8 + 16 {
        // RFC 6979 3.2 step h: T = T || HMAC_K(V) until T covers qlen bits,
        // then k = bits2int(T). One round is enough for P-256 and P-384, where
        // the HMAC output is exactly the order width; P-521 needs two, because
        // SHA-512 gives 512 bits against a 521-bit order.
        let mut tlen = 0usize;
        while tlen * 8 < C::ORDER_BITS {
            hmac(keyed, &[v], tag);
            v.copy_from_slice(tag);
            let take = core::cmp::min(tag_len, MAX_T - tlen);
            t_buf[tlen..tlen + take].copy_from_slice(&v[..take]);
            tlen += take;
        }
        bits2int(&t_buf[..tlen], C::ORDER_BITS, &mut candidate_buf);

        // Accept only a canonical, non-zero scalar. This frame's copy is
        // wiped as it leaves, the returned one and a skipped one alike.
        if let Some(candidate) = C::scalar_from_slice(&candidate_buf[..n]) {
            let candidate = Wiped::new(candidate);
            if !bool::from(candidate.is_zero()) {
                if found == attempt {
                    k_buf.zeroize();
                    v_buf.zeroize();
                    tag_buf.zeroize();
                    t_buf.zeroize();
                    candidate_buf.zeroize();
                    return Ok(*candidate);
                }
                found += 1;
            }
        }

        // K = HMAC_K(V || 0x00); V = HMAC_K(V)
        hmac(keyed, &[v, &[0x00]], k);
        rekey(keyed, k)?;
        hmac(keyed, &[v], tag);
        v.copy_from_slice(tag);
    }

    k_buf.zeroize();
    v_buf.zeroize();
    tag_buf.zeroize();
    t_buf.zeroize();
    candidate_buf.zeroize();
    Err(ic_core::err!(
        Internal,
        "rfc6979 nonce generation did not converge"
    ))
}

/// `HMAC_K(parts...)` into `out`, `TAG_LEN` bytes, from `keyed`, the state
/// with `K` already set up. Never inlined, so that the clone it works on is
/// in this frame and popped on return, not one more state in
/// `rfc6979_nonce`'s. Into the caller's buffer: returned by value, each tag
/// (a K or a V) was a local of `rfc6979_nonce`'s frame, four of them side
/// by side, which nothing wiped (docs/CONSTANT_TIME.md, "Ed448, RSA and FFDH
/// residue without `std`"). Finished in place, straight into `out`: a
/// finalization that took the clone by value copied it, and the copy left
/// behind held the last V (docs/CONSTANT_TIME.md, "Residue follow-ups").
#[inline(never)]
fn hmac<H: Mac>(keyed: &H, parts: &[&[u8]], out: &mut [u8]) {
    let mut mac = keyed.clone();
    for part in parts {
        mac.update(part);
    }
    mac.finalize_into(out);
}

/// Key `keyed` afresh with `key`, in place, the old state wiped as it is
/// replaced. Never inlined, for the same reason as [`hmac`]: the key setup's
/// temporaries are in this frame. In place rather than `H::new`, whose
/// returned state was copied, and the copy left behind.
#[inline(never)]
fn rekey<H: Mac>(keyed: &mut H, key: &[u8]) -> Result<()> {
    keyed.rekey(key)
}

/// Load a private key, rejecting zero and anything at or above `n`.
fn load_private_key<C: Curve>(bytes: &[u8]) -> Result<C::Scalar> {
    ensure!(
        bytes.len() == C::SCALAR_BYTES,
        InvalidLength,
        "ecdsa private key"
    );
    let d = C::scalar_from_slice(bytes).ok_or(ic_core::err!(
        InvalidParameter,
        "ecdsa private key is not less than n"
    ))?;
    ensure!(
        !bool::from(d.is_zero()),
        InvalidParameter,
        "ecdsa private key must not be zero"
    );
    Ok(d)
}

/// The pairwise consistency test for a generated signing key pair
/// (FIPS 140-3 §10.3.A.2): sign a fixed probe message with deterministic
/// RFC 6979 ECDSA and verify the signature against `public_key`.
///
/// Does not enter the module error state itself so unit tests can exercise
/// mismatch rejection; [`generate`] wraps it in
/// [`ic_core::module::conditional_self_test`].
#[inline(never)]
fn pairwise_consistency<C: EcdsaCurve>(private_key: &[u8], public_key: &[u8]) -> Result<()> {
    const PROBE: &[u8] = b"ic-ec/ecdsa-pairwise-consistency";
    let sig_len = 2 * C::SCALAR_BYTES;
    let mut sig = [0u8; 2 * MAX_SCALAR];
    let ok = sign_unscrubbed::<C>(private_key, PROBE, &mut sig[..sig_len]).and_then(|()| {
        let digest = C::Digest::digest(PROBE);
        verify_digest::<C>(public_key, digest.as_ref(), &sig[..sig_len])
    });
    sig.zeroize();
    ok.map_err(|_| {
        ic_core::err!(
            SelfTestFailed,
            "ecdsa key pair failed its pairwise consistency test; the key is withheld"
        )
    })
}

/// Generate an ECDSA key pair by rejection sampling onto `[1, n - 1]`
/// (FIPS 186-5 Appendix A.2.2).
///
/// Writes the big-endian private scalar into `private_out` and the SEC1
/// uncompressed public key into `public_out`. Runs the FIPS 140-3 §10.3.A.2
/// pairwise consistency test (deterministic sign + verify) before returning;
/// a consistency failure enters the module error state (`SelfTestFailed`). On
/// any error after length checks, both output buffers are wiped.
pub fn generate<C: EcdsaCurve, R: RandomSource + ?Sized>(
    rng: &mut R,
    private_out: &mut [u8],
    public_out: &mut [u8],
) -> Result<()> {
    ic_core::module::operational()?;
    ensure!(
        private_out.len() == C::SCALAR_BYTES,
        InvalidLength,
        "ecdsa private key buffer"
    );
    ensure!(
        public_out.len() == 1 + 2 * C::FIELD_BYTES,
        InvalidLength,
        "ecdsa public key buffer"
    );
    let sampled = super::ecdh::sample_private_key::<C, R>(rng, private_out);
    ic_core::stack_scrub::<{ super::arith::DECODE_SCRUB }>();
    let outcome = sampled
        .and_then(|()| public_key_unscrubbed::<C>(private_out, public_out))
        .and_then(|()| {
            ic_core::module::conditional_self_test(pairwise_consistency::<C>(
                private_out,
                public_out,
            ))
        });
    if outcome.is_err() {
        private_out.zeroize();
        public_out.zeroize();
    }
    scrub_sign_stack::<C>();
    outcome
}

/// Compute the public key, SEC1 uncompressed.
pub fn public_key<C: EcdsaCurve>(private_key: &[u8], out: &mut [u8]) -> Result<()> {
    ic_core::module::operational()?;
    ensure!(
        out.len() == 1 + 2 * C::FIELD_BYTES,
        InvalidLength,
        "ecdsa public key buffer"
    );
    let outcome = public_key_unscrubbed::<C>(private_key, out);
    scrub_key_stack::<C>();
    outcome
}

/// `public_key` after its checks: the scalar and the multiplication live in
/// this frame and below it, where `scrub_key_stack` reaches once it returns.
#[inline(never)]
fn public_key_unscrubbed<C: EcdsaCurve>(private_key: &[u8], out: &mut [u8]) -> Result<()> {
    let d = Wiped::new(load_private_key::<C>(private_key)?);
    let q = Point::<C>::mul_generator(&d)
        .to_affine()
        .ok_or(ic_core::err!(Internal, "public key is the identity"))?;
    // See the note in `ecdh::public_key`: the length check above and the
    // encoder must agree, and this is what says so if they stop.
    ensure!(
        q.write_uncompressed(out),
        Internal,
        "public key buffer length disagrees with the encoder"
    );
    Ok(())
}

/// Compute the public key, SEC1 compressed.
pub fn public_key_compressed<C: EcdsaCurve>(private_key: &[u8], out: &mut [u8]) -> Result<()> {
    ic_core::module::operational()?;
    ensure!(
        out.len() == 1 + C::FIELD_BYTES,
        InvalidLength,
        "ecdsa compressed key buffer"
    );
    let outcome = public_key_compressed_unscrubbed::<C>(private_key, out);
    scrub_key_stack::<C>();
    outcome
}

/// `public_key_compressed` after its checks, in its own frame as
/// [`public_key_unscrubbed`] is.
#[inline(never)]
fn public_key_compressed_unscrubbed<C: EcdsaCurve>(
    private_key: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let d = Wiped::new(load_private_key::<C>(private_key)?);
    let q = Point::<C>::mul_generator(&d)
        .to_affine()
        .ok_or(ic_core::err!(Internal, "public key is the identity"))?;
    ensure!(
        q.write_compressed(out),
        Internal,
        "compressed key buffer length disagrees with the encoder"
    );
    Ok(())
}

/// Sign `message`, writing fixed-width `r || s`.
pub fn sign<C: EcdsaCurve>(private_key: &[u8], message: &[u8], signature: &mut [u8]) -> Result<()> {
    ic_core::module::operational()?;
    let n = C::SCALAR_BYTES;
    ensure!(
        signature.len() == 2 * n,
        InvalidLength,
        "ecdsa signature buffer"
    );
    let outcome = sign_unscrubbed::<C>(private_key, message, signature);
    scrub_sign_stack::<C>();
    outcome
}

/// `sign` after its checks: the private scalar, the nonce, its inverse and
/// the RFC 6979 state live in this frame and below it, where
/// `scrub_sign_stack` reaches once it returns.
#[inline(never)]
fn sign_unscrubbed<C: EcdsaCurve>(
    private_key: &[u8],
    message: &[u8],
    signature: &mut [u8],
) -> Result<()> {
    let n = C::SCALAR_BYTES;
    let d = Wiped::new(load_private_key::<C>(private_key)?);

    let digest = C::Digest::digest(message);
    let h1 = digest.as_ref();
    let e = C::scalar_reduce_slice(h1);

    // Both rejections below have negligible probability; the loop is here so
    // that "negligible" never becomes "silently wrong".
    //
    // The nonce, its inverse, `r*d` and `e + r*d` are each as good as the
    // private key to whoever holds one with the signature; like `d`, they
    // are wiped as they leave scope, on every path (`Wiped`).
    for attempt in 0..8 {
        let k = Wiped::new(rfc6979_nonce::<C>(private_key, h1, attempt)?);

        let x = Point::<C>::mul_generator(&k)
            .to_affine_x()
            .ok_or(ic_core::err!(Internal, "kG is the identity"))?;
        let r = C::scalar_reduce_slice(x.to_bytes().as_ref());
        if bool::from(r.is_zero()) {
            continue;
        }

        // s = k^-1 (e + r*d)
        let k_inv = Wiped::new(k.invert());
        let rd = Wiped::new(r.mul(&d));
        let sum = Wiped::new(e.add(&rd));
        let s = k_inv.mul(&sum);
        if bool::from(s.is_zero()) {
            continue;
        }

        signature[..n].copy_from_slice(r.to_bytes().as_ref());
        signature[n..].copy_from_slice(s.to_bytes().as_ref());
        return Ok(());
    }

    Err(ic_core::err!(Internal, "ecdsa signing did not converge"))
}

/// Verify a fixed-width `r || s` signature.
pub fn verify<C: EcdsaCurve>(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    ic_core::module::operational()?;
    let digest = C::Digest::digest(message);
    verify_digest::<C>(public_key, digest.as_ref(), signature)
}

/// Digest widths `verify_prehash` accepts, on every curve (for instance
/// [`crate::p256::EcdsaP256Sha256::verify_prehash`]): those of SHA-224, SHA-256,
/// SHA-384 and SHA-512, and of SHA-3 and SHA-512/t at the same widths.
///
/// SHA-1's 20 bytes are not among them. This library offers no SHA-1 for
/// signatures: its registry entry is excluded, and its one SHA-1,
/// `ic_hash::Sha1Dc`, exists to check data already named by SHA-1. Accepting
/// the width here would make this the one way to verify a signature over it.
pub const PREHASH_LENS: [usize; 4] = [28, 32, 48, 64];

/// Verify a fixed-width `r || s` signature over a digest the caller computed.
///
/// For signatures made with a hash other than the curve's own, which X.509 and
/// other protocols allow: P-384 with SHA-512, P-256 with SHA-384. The digest is
/// turned into the scalar `e` as FIPS 186-5 section 6.4.2 specifies, by taking
/// its leftmost bits up to the width of the group order; for every width in
/// [`PREHASH_LENS`] that is the leftmost bytes, which `scalar_reduce_slice`
/// takes.
///
/// The digest must also be at least as wide as the curve's strength demands:
/// 32 bytes on P-256, 48 on P-384, 64 on P-521. A narrower one would make the
/// hash the weakest part of the signature -- SHA-224 under P-521 is 112-bit
/// collision resistance under a 256-bit key -- and SP 800-57 asks for a hash at
/// least as strong as the key. That rule is enforced here rather than left to
/// the caller, because the digest's width is the one thing about it this
/// function can see.
///
/// Which hash produced the digest is still the caller's to establish: a
/// 64-byte BLAKE2b digest is as wide as SHA-512's, and nothing here can tell
/// them apart.
pub fn verify_prehash<C: EcdsaCurve>(
    public_key: &[u8],
    digest: &[u8],
    signature: &[u8],
) -> Result<()> {
    ic_core::module::operational()?;
    ensure!(
        PREHASH_LENS.contains(&digest.len()),
        InvalidLength,
        "ecdsa digest must be 28, 32, 48 or 64 bytes"
    );
    ensure!(
        digest.len() >= min_prehash_len::<C>(),
        InvalidLength,
        "ecdsa digest narrower than the curve's strength"
    );
    verify_digest::<C>(public_key, digest, signature)
}

/// The narrowest digest `verify_prehash` accepts on `C`: as wide as the
/// order, or SHA-512's 64 bytes where the order is wider (P-521).
pub fn min_prehash_len<C: EcdsaCurve>() -> usize {
    core::cmp::min(C::SCALAR_BYTES, 64)
}

/// The verification both entry points share, from the digest onwards.
fn verify_digest<C: EcdsaCurve>(public_key: &[u8], digest: &[u8], signature: &[u8]) -> Result<()> {
    let n = C::SCALAR_BYTES;
    ensure!(signature.len() == 2 * n, InvalidLength, "ecdsa signature");

    let q = AffinePoint::<C>::from_sec1(public_key).ok_or(ic_core::err!(
        MalformedEncoding,
        "ecdsa public key is not a curve point"
    ))?;

    // r and s must both be canonical and non-zero. A non-canonical encoding is
    // rejected rather than reduced, so a signature has exactly one valid byte
    // representation. Everything in verification is public.
    let r = C::scalar_from_slice_public(&signature[..n]).ok_or(ic_core::err!(
        MalformedEncoding,
        "ecdsa r is not less than n"
    ))?;
    let s = C::scalar_from_slice_public(&signature[n..]).ok_or(ic_core::err!(
        MalformedEncoding,
        "ecdsa s is not less than n"
    ))?;
    ensure!(
        !bool::from(r.is_zero()) && !bool::from(s.is_zero()),
        MalformedEncoding,
        "ecdsa r and s must be non-zero"
    );

    let e = C::scalar_reduce_slice(digest);

    let w = s.invert();
    let u1 = e.mul(&w);
    let u2 = r.mul(&w);

    let point = Point::<C>::mul_double(&u1, &Point::<C>::from_affine(&q), &u2);

    // The signature is valid when x(point) mod n = r, x in [0, p). Every
    // curve here has n < p < 2n, so that is x = r, or x = r + n where r + n
    // is below p; both are checked against the Jacobian X as x * Z^2 = X,
    // which saves the inversion to affine. `&signature[..n]` is already the
    // canonical encoding of `r`. Everything here is public.
    let r_bytes = &signature[..n];
    let mut xs = [C::Field::ZERO; 2];
    let mut count = 0;
    if let Some(x) = C::field_from_slice_public(r_bytes) {
        xs[count] = x;
        count += 1;
    }
    if let Some(x) = r_plus_n::<C>(r_bytes).and_then(|b| C::field_from_slice_public(&b[..n])) {
        xs[count] = x;
        count += 1;
    }
    if point.x_is_one_of_vartime(&xs[..count]) {
        Ok(())
    } else {
        Err(ic_core::err!(AuthenticationFailed, "ecdsa"))
    }
}

/// `r + n` as big-endian bytes of the scalar width, or `None` if it does not
/// fit.
fn r_plus_n<C: Curve>(r: &[u8]) -> Option<[u8; MAX_SCALAR]> {
    let len = r.len();
    let n_bytes = C::Scalar::MODULUS_BYTES;
    let n_bytes = n_bytes.as_ref();
    let mut out = [0u8; MAX_SCALAR];
    let mut carry = 0u16;
    for i in (0..len).rev() {
        let s = r[i] as u16 + n_bytes[i] as u16 + carry;
        out[i] = s as u8;
        carry = s >> 8;
    }
    (carry == 0).then_some(out)
}

/// Whether `s` is above `n/2`.
fn is_high_s<C: Curve>(s: &C::Scalar) -> bool {
    let bytes = s.to_bytes();
    let bytes = bytes.as_ref();

    // floor(n / 2), by shifting the odd modulus encoding right one bit.
    let n_bytes = C::Scalar::MODULUS_BYTES;
    let n_bytes = n_bytes.as_ref();
    let mut half = [0u8; MAX_SCALAR];
    let len = n_bytes.len();
    let mut carry = 0u8;
    for i in 0..len {
        let v = n_bytes[i];
        half[i] = (v >> 1) | (carry << 7);
        carry = v & 1;
    }

    // Compare big-endian, most significant byte first. Both operands are public
    // wherever this is called.
    for i in 0..len {
        if bytes[i] != half[i] {
            return bytes[i] > half[i];
        }
    }
    false
}

/// Rewrite a signature to its low-`s` form, if it is not already.
///
/// ECDSA is malleable: `(r, s)` and `(r, n - s)` are both valid for the same
/// message, so a signature is not a unique identifier unless one form is
/// chosen. FIPS 186-5 and RFC 6979 accept both, and this library signs and
/// verifies per the standard, so normalization is offered rather than imposed —
/// apply it when a signature doubles as a database key or a transaction id.
pub fn normalize_s<C: EcdsaCurve>(signature: &mut [u8]) -> Result<()> {
    let n = C::SCALAR_BYTES;
    ensure!(signature.len() == 2 * n, InvalidLength, "ecdsa signature");
    let s = C::scalar_from_slice(&signature[n..]).ok_or(ic_core::err!(
        MalformedEncoding,
        "ecdsa s is not less than n"
    ))?;
    if is_high_s::<C>(&s) {
        let flipped = C::Scalar::ZERO.sub(&s);
        signature[n..].copy_from_slice(flipped.to_bytes().as_ref());
    }
    Ok(())
}

/// Whether a signature is already in low-`s` form.
pub fn has_low_s<C: EcdsaCurve>(signature: &[u8]) -> Result<bool> {
    let n = C::SCALAR_BYTES;
    ensure!(signature.len() == 2 * n, InvalidLength, "ecdsa signature");
    let s = C::scalar_from_slice(&signature[n..]).ok_or(ic_core::err!(
        MalformedEncoding,
        "ecdsa s is not less than n"
    ))?;
    Ok(!is_high_s::<C>(&s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p256::P256;
    use crate::p384::P384;

    /// RFC 6979 section 3.2, steps b to h, transcribed for widths where the
    /// HMAC output is the order's (P-256, P-384): every MAC set up from its
    /// key afresh, as the text reads, and the candidate after `attempt`
    /// rejections returned as bytes. It shares nothing with `rfc6979_nonce`
    /// but the HMAC.
    fn reference<C: EcdsaCurve>(x: &[u8], h1: &[u8], attempt: usize) -> std::vec::Vec<u8> {
        let mac = |key: &[u8], parts: &[&[u8]]| -> std::vec::Vec<u8> {
            let mut m = C::Hmac::new(key).unwrap();
            for p in parts {
                m.update(p);
            }
            m.finalize().as_ref().to_vec()
        };
        let hlen = <C::Hmac as Mac>::TAG_LEN;
        let e = C::scalar_reduce_slice(h1).to_bytes();
        let mut v = std::vec![0x01u8; hlen];
        let mut k = std::vec![0x00u8; hlen];
        k = mac(&k, &[&v, &[0x00], x, e.as_ref()]);
        v = mac(&k, &[&v]);
        k = mac(&k, &[&v, &[0x01], x, e.as_ref()]);
        v = mac(&k, &[&v]);
        let mut seen = 0;
        loop {
            v = mac(&k, &[&v]);
            let candidate = v.clone();
            let ok = C::scalar_from_slice(&candidate).is_some_and(|c| !bool::from(c.is_zero()));
            if ok {
                if seen == attempt {
                    return candidate;
                }
                seen += 1;
            }
            k = mac(&k, &[&v, &[0x00]]);
            v = mac(&k, &[&v]);
        }
    }

    /// The nonce, and the nonces after one, two and three rejections --
    /// which signing asks for only when `r` or `s` is zero, and so which no
    /// published vector reaches -- against the transcription.
    fn nonces_agree<C: EcdsaCurve>() {
        let x = std::vec![0x5au8; C::SCALAR_BYTES];
        for msg in [&b"sample"[..], b"test", b""] {
            let h1 = C::Digest::digest(msg);
            for attempt in 0..4 {
                let got = rfc6979_nonce::<C>(&x, h1.as_ref(), attempt).unwrap();
                let want = reference::<C>(&x, h1.as_ref(), attempt);
                assert_eq!(got.to_bytes().as_ref(), &want[..], "attempt {attempt}");
            }
        }
    }

    #[test]
    fn nonces_after_rejection_follow_rfc_6979() {
        nonces_agree::<P256>();
        nonces_agree::<P384>();
    }

    /// P-384 signatures, whose nonce inverse is now divsteps, are the bytes
    /// the inverse by Fermat gives: over many keys and messages, `s` is
    /// recomputed from the same RFC 6979 nonce as `k^(n-2) (e + r d)`, by the
    /// generic windowed exponentiation signing used before, and `r` from
    /// `kG` as signing does. A disagreement in the inverse changes `s`.
    #[test]
    fn p384_signatures_are_those_of_the_inverse_by_fermat() {
        use crate::p384::Fn;
        let mut exp = Fn::MODULUS;
        exp[0] -= 2;
        let mut state = 0x6979_0384_u64;
        let mut next = || {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        for i in 0..200usize {
            let mut key = [0u8; 48];
            for chunk in key.chunks_mut(8) {
                chunk.copy_from_slice(&next().to_be_bytes());
            }
            // Below the order, and the edges of the range on two of them.
            key[0] &= 0x7f;
            if i == 0 {
                key = [0; 48];
                key[47] = 1;
            }
            let message: std::vec::Vec<u8> = (0..i % 97).map(|_| next() as u8).collect();
            let mut sig = [0u8; 96];
            sign::<P384>(&key, &message, &mut sig).unwrap();

            let d = load_private_key::<P384>(&key).unwrap();
            let digest = <P384 as EcdsaCurve>::Digest::digest(&message);
            let e = P384::scalar_reduce_slice(digest.as_ref());
            let k = rfc6979_nonce::<P384>(&key, digest.as_ref(), 0).unwrap();
            let x = Point::<P384>::mul_generator(&k).to_affine_x().unwrap();
            let r = P384::scalar_reduce_slice(x.to_bytes().as_ref());
            let s = k.pow(&exp).mul(&e.add(&r.mul(&d)));
            assert_eq!(&sig[..48], r.to_bytes().as_ref(), "r, key {i}");
            assert_eq!(&sig[48..], s.to_bytes().as_ref(), "s, key {i}");
        }
    }

    /// Every secret scalar signing and key derivation hold in their own
    /// frames is wiped as it leaves scope, on the refusals too: the count of
    /// `Wiped` drops is the count of guarded values, and each found its value
    /// zero after the wipe. Signing with one attempt holds six: `d`,
    /// `rfc6979_nonce`'s copy of the nonce, `k`, `k^-1`, `r*d` and
    /// `e + r*d`.
    #[cfg(feature = "std")]
    fn secret_scalars_are_wiped<C: EcdsaCurve>() {
        use crate::nist::arith::wiped_probe;
        let n = C::SCALAR_BYTES;
        // Below the order on every curve.
        let mut key = std::vec![0x5au8; n];
        key[0] = 0;
        let mut sig = std::vec![0u8; 2 * n];
        let mut pk = std::vec![0u8; 1 + 2 * C::FIELD_BYTES];
        let mut pkc = std::vec![0u8; 1 + C::FIELD_BYTES];

        wiped_probe::reset();
        sign::<C>(&key, b"wipe", &mut sig).unwrap();
        assert_eq!(wiped_probe::snapshot(), (6, 0), "{} sign", C::NAME);

        wiped_probe::reset();
        public_key::<C>(&key, &mut pk).unwrap();
        assert_eq!(wiped_probe::snapshot(), (1, 0), "{} public_key", C::NAME);
        wiped_probe::reset();
        public_key_compressed::<C>(&key, &mut pkc).unwrap();
        assert_eq!(wiped_probe::snapshot(), (1, 0), "{} compressed", C::NAME);
        verify::<C>(&pk, b"wipe", &sig).unwrap();

        // A zero key is refused before anything is loaded: nothing to wipe.
        wiped_probe::reset();
        assert!(sign::<C>(&std::vec![0u8; n], b"wipe", &mut sig).is_err());
        assert_eq!(wiped_probe::snapshot(), (0, 0), "{} refused", C::NAME);
    }

    #[test]
    #[cfg(feature = "std")]
    fn signing_wipes_its_secret_scalars() {
        secret_scalars_are_wiped::<P256>();
        secret_scalars_are_wiped::<P384>();
        secret_scalars_are_wiped::<crate::p521::P521>();
    }

    /// Where a verification's time goes, piece by piece, on whichever
    /// backend this CPU and build select. A measurement, not a check: run
    /// with `cargo test --release -p ic-ec -- --ignored --nocapture
    /// where_verification_spends_its_time`, and with `RUSTFLAGS="--cfg
    /// ic_no_avx512"` for the MULX/ADX path on a CPU with AVX-512.
    // It times the tabled verification, which exists only with `std`.
    #[cfg(feature = "std")]
    #[test]
    #[ignore = "timing; run manually with --release"]
    fn where_verification_spends_its_time() {
        fn ns(label: &str, iters: u32, mut f: impl FnMut()) {
            use std::time::Instant;
            let mut best = f64::INFINITY;
            for _ in 0..9 {
                let t = Instant::now();
                for _ in 0..iters {
                    f();
                }
                best = best.min(t.elapsed().as_secs_f64() * 1e9 / iters as f64);
            }
            std::println!("{label:40} {best:10.1} ns");
        }
        fn curve<C: EcdsaCurve>() {
            use core::hint::black_box;
            std::println!("{}", C::NAME);
            let n = C::SCALAR_BYTES;
            let key = std::vec![0x5au8; n];
            let mut pk = std::vec![0u8; 1 + 2 * C::FIELD_BYTES];
            public_key::<C>(&key, &mut pk).unwrap();
            let mut sig = std::vec![0u8; 2 * n];
            sign::<C>(&key, b"message", &mut sig).unwrap();
            C::prepare_generator_table();
            ns("verify", 300, || {
                verify::<C>(black_box(&pk), b"message", black_box(&sig)).unwrap();
            });
            ns("digest", 3000, || {
                black_box(C::Digest::digest(black_box(b"message")));
            });
            ns("decode public key", 3000, || {
                black_box(AffinePoint::<C>::from_sec1(black_box(&pk)));
            });
            let s = C::scalar_from_slice(&sig[n..]).unwrap();
            let r = C::scalar_from_slice(&sig[..n]).unwrap();
            ns("s^-1 mod n", 3000, || {
                black_box(black_box(s).invert());
            });
            let w = s.invert();
            let u1 = r.mul(&w).mul(&w);
            let u2 = r.mul(&w);
            ns("u1, u2", 30000, || {
                black_box(black_box(r).mul(&black_box(w)));
            });
            let q = Point::<C>::from_affine(&AffinePoint::<C>::from_sec1(&pk).unwrap());
            ns("mul_double", 300, || {
                black_box(Point::<C>::mul_double(&black_box(u1), &q, &black_box(u2)));
            });
            {
                use super::super::point::{wnaf_events_vartime, wnaf_vartime};
                use super::super::verify::{
                    joint_vartime, odd_multiples_affine_vartime, Q_ODD, Q_WIDTH,
                };
                ns("  Q's odd multiples, affine", 3000, || {
                    black_box(odd_multiples_affine_vartime::<C, Q_ODD>(&black_box(q)));
                });
                let qt: [AffinePoint<C>; Q_ODD] = odd_multiples_affine_vartime(&q);
                let gt = C::odd_generator_multiples();
                let (ab, bb) = (u1.to_bytes(), u2.to_bytes());
                ns("  both non-adjacent forms", 3000, || {
                    black_box(wnaf_events_vartime(
                        black_box(ab.as_ref()),
                        C::VERIFY_G_WIDTH,
                    ));
                    black_box(wnaf_events_vartime(black_box(bb.as_ref()), Q_WIDTH));
                });
                let (gn, gl) = wnaf_vartime(ab.as_ref(), C::VERIFY_G_WIDTH);
                let (qn, ql) = wnaf_vartime(bb.as_ref(), Q_WIDTH);
                let (ge, gcnt) = wnaf_events_vartime(ab.as_ref(), C::VERIFY_G_WIDTH);
                let (qe, qcnt) = wnaf_events_vartime(bb.as_ref(), Q_WIDTH);
                let len = gl.max(ql);
                let adds = gcnt + qcnt;
                std::println!("  {len} doublings, {adds} additions");
                ns("  the chain, fast where there is one", 300, || {
                    black_box(
                        C::mul_double_vartime_fast(gt, &qt, &gn[..len], &qn[..len])
                            .unwrap_or_else(Point::identity),
                    );
                });
                ns("  the chain from Q itself, where there is one", 300, || {
                    black_box(
                        C::mul_double_vartime_lanes(gt, &q, &ge[..gcnt], &qe[..qcnt])
                            .unwrap_or_else(Point::identity),
                    );
                });
                ns("  the chain, field operations", 300, || {
                    black_box(joint_vartime(gt, &qt, &gn[..len], &qn[..len]));
                });
            }
            ns("  u1 * G, table, vartime", 1000, || {
                black_box(Point::<C>::mul_generator_vartime(&black_box(u1)));
            });
            ns("  u2 * Q, wNAF 5", 300, || {
                black_box(black_box(q).mul_scalar_vartime(&black_box(u2)));
            });
            let p = q.double();
            ns("  double", 30000, || {
                black_box(black_box(p).double());
            });
            ns("  add_vartime", 30000, || {
                black_box(black_box(p).add_vartime(&black_box(q)));
            });
            let qa = AffinePoint::<C>::from_sec1(&pk).unwrap();
            ns("  add_affine_vartime", 30000, || {
                black_box(black_box(p).add_affine_vartime(&black_box(qa.x), &black_box(qa.y)));
            });
            ns("  field inversion", 3000, || {
                black_box(black_box(qa.x).invert());
            });
            let x = qa.x;
            ns("x_is_one_of_vartime", 30000, || {
                black_box(black_box(p).x_is_one_of_vartime(&[black_box(x), black_box(x)]));
            });
        }
        curve::<P256>();
        curve::<P384>();
    }

    /// Where a signature's time goes, piece by piece, as
    /// [`where_verification_spends_its_time`]: run with `cargo test
    /// --release -p ic-ec -- --ignored --nocapture
    /// where_signing_spends_its_time`.
    #[cfg(feature = "std")]
    #[test]
    #[ignore = "timing; run manually with --release"]
    fn where_signing_spends_its_time() {
        fn ns(label: &str, iters: u32, mut f: impl FnMut()) {
            use std::time::Instant;
            let mut best = f64::INFINITY;
            for _ in 0..9 {
                let t = Instant::now();
                for _ in 0..iters {
                    f();
                }
                best = best.min(t.elapsed().as_secs_f64() * 1e9 / iters as f64);
            }
            std::println!("{label:40} {best:10.1} ns");
        }
        fn curve<C: EcdsaCurve>() {
            use core::hint::black_box;
            std::println!("{}", C::NAME);
            let n = C::SCALAR_BYTES;
            // Below every order, P-521's included.
            let mut key = std::vec![0x5au8; n];
            key[0] = 0;
            let mut sig = std::vec![0u8; 2 * n];
            ns("sign", 300, || {
                sign::<C>(black_box(&key), b"message", &mut sig).unwrap();
            });
            ns("  digest", 3000, || {
                black_box(C::Digest::digest(black_box(b"message")));
            });
            let digest = C::Digest::digest(b"message");
            let h1 = digest.as_ref();
            ns("  rfc 6979 nonce", 1000, || {
                black_box(rfc6979_nonce::<C>(black_box(&key), black_box(h1), 0).unwrap());
            });
            let k = rfc6979_nonce::<C>(&key, h1, 0).unwrap();
            ns("  k * G, affine x", 300, || {
                black_box(Point::<C>::mul_generator(&black_box(k)).to_affine_x());
            });
            ns("  k^-1", 1000, || {
                black_box(black_box(k).invert());
            });
            let d = load_private_key::<C>(&key).unwrap();
            let e = C::scalar_reduce_slice(h1);
            let x = Point::<C>::mul_generator(&k).to_affine_x().unwrap();
            let k_inv = k.invert();
            ns("  r, s and their encodings", 30000, || {
                let r = C::scalar_reduce_slice(black_box(x).to_bytes().as_ref());
                let s = black_box(k_inv).mul(&e.add(&r.mul(&black_box(d))));
                black_box((r.to_bytes(), s.to_bytes()));
            });
            ns("  load private key", 30000, || {
                black_box(load_private_key::<C>(black_box(&key)).unwrap());
            });
            ns("  stack scrub", 3000, || {
                scrub_sign_stack::<C>();
            });
        }
        curve::<P256>();
        curve::<P384>();
        curve::<crate::p521::P521>();
    }

    /// The nonce transcription against the code, on curves whose hash is the
    /// order's width: secp256k1 and the three Brainpool curves.
    #[cfg(not(ic_approved_only))]
    mod other_curves {
        use super::*;
        use crate::brainpool::p256r1::BrainpoolP256r1;
        use crate::brainpool::p384r1::BrainpoolP384r1;
        use crate::brainpool::p512r1::BrainpoolP512r1;
        use crate::secp256k1::Secp256k1;

        #[test]
        fn nonces_after_rejection_follow_rfc_6979_on_the_other_curves() {
            nonces_agree::<Secp256k1>();
            nonces_agree::<BrainpoolP256r1>();
            nonces_agree::<BrainpoolP384r1>();
            nonces_agree::<BrainpoolP512r1>();
        }
    }

    struct ScriptRng {
        draws: std::vec::Vec<std::vec::Vec<u8>>,
        pos: usize,
        fallback: Option<u8>,
        fail_after: Option<usize>,
        calls: usize,
    }

    impl ScriptRng {
        fn sequence(draws: std::vec::Vec<std::vec::Vec<u8>>) -> Self {
            Self {
                draws,
                pos: 0,
                fallback: None,
                fail_after: None,
                calls: 0,
            }
        }

        fn constant(byte: u8) -> Self {
            Self {
                draws: std::vec::Vec::new(),
                pos: 0,
                fallback: Some(byte),
                fail_after: None,
                calls: 0,
            }
        }

        fn failing(fail_after: usize) -> Self {
            Self {
                draws: std::vec::Vec::new(),
                pos: 0,
                fallback: Some(0x42),
                fail_after: Some(fail_after),
                calls: 0,
            }
        }
    }

    impl RandomSource for ScriptRng {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            if self.fail_after == Some(self.calls) {
                return Err(ic_core::err!(EntropyFailure, "mock rng failure"));
            }
            self.calls += 1;
            if self.pos < self.draws.len() {
                out.copy_from_slice(&self.draws[self.pos]);
                self.pos += 1;
                Ok(())
            } else if let Some(b) = self.fallback {
                out.fill(b);
                Ok(())
            } else {
                Err(ic_core::err!(EntropyFailure, "mock rng exhausted"))
            }
        }
    }

    fn add_one_be(bytes: &[u8]) -> std::vec::Vec<u8> {
        let mut out = bytes.to_vec();
        let mut carry = 1u16;
        for b in out.iter_mut().rev() {
            let s = *b as u16 + carry;
            *b = s as u8;
            carry = s >> 8;
        }
        assert_eq!(carry, 0);
        out
    }

    fn sub_one_be(bytes: &[u8]) -> std::vec::Vec<u8> {
        let mut out = bytes.to_vec();
        let mut borrow = 1u16;
        for b in out.iter_mut().rev() {
            let d = (*b as u16).wrapping_sub(borrow);
            *b = d as u8;
            borrow = (d >> 8) & 1;
        }
        assert_eq!(borrow, 0);
        out
    }

    fn test_ecdsa_generate_for<C: EcdsaCurve>() {
        let sk_len = C::SCALAR_BYTES;
        let pk_len = 1 + 2 * C::FIELD_BYTES;
        let sig_len = 2 * C::SCALAR_BYTES;
        let order = C::Scalar::MODULUS_BYTES;
        let order = order.as_ref();

        let zero = std::vec![0u8; sk_len];
        let mut one = std::vec![0u8; sk_len];
        one[sk_len - 1] = 1;
        let n_minus_1 = sub_one_be(order);
        let n_exact = order.to_vec();
        let n_plus_1 = add_one_be(order);
        let all_ff = std::vec![0xffu8; sk_len];

        // Reject 0, n, n+1, 0xff..ff, then accept 1.
        let mut rng = ScriptRng::sequence(std::vec![
            zero,
            n_exact.clone(),
            n_plus_1,
            all_ff,
            one.clone(),
        ]);
        let mut sk = std::vec![0xaau8; sk_len];
        let mut pk = std::vec![0xbbu8; pk_len];
        generate::<C, _>(&mut rng, &mut sk, &mut pk).unwrap();
        assert_eq!(rng.calls, 5, "{}", C::NAME);
        assert_eq!(sk, one, "{}", C::NAME);

        // Sign/verify round-trip with generated key pair.
        let mut sig = std::vec![0u8; sig_len];
        sign::<C>(&sk, b"generated ecdsa key", &mut sig).unwrap();
        verify::<C>(&pk, b"generated ecdsa key", &sig).unwrap();
        sig[0] ^= 1;
        assert!(verify::<C>(&pk, b"generated ecdsa key", &sig).is_err());

        // Reject n, then accept n - 1, and round-trip sign/verify.
        let mut rng = ScriptRng::sequence(std::vec![n_exact, n_minus_1.clone()]);
        generate::<C, _>(&mut rng, &mut sk, &mut pk).unwrap();
        assert_eq!(rng.calls, 2, "{}", C::NAME);
        assert_eq!(sk, n_minus_1, "{}", C::NAME);
        sign::<C>(&sk, b"n-1 key", &mut sig).unwrap();
        verify::<C>(&pk, b"n-1 key", &sig).unwrap();

        // Retry exhaustion wipes both outputs and does not trip error state.
        let mut stuck = ScriptRng::constant(0);
        sk.fill(0xcc);
        pk.fill(0xdd);
        let err = generate::<C, _>(&mut stuck, &mut sk, &mut pk).unwrap_err();
        assert_eq!(
            err.kind(),
            ic_core::ErrorKind::EntropyFailure,
            "{}",
            C::NAME
        );
        assert_eq!(stuck.calls, 64, "{}", C::NAME);
        assert!(sk.iter().all(|&b| b == 0));
        assert!(pk.iter().all(|&b| b == 0));
        assert!(!ic_core::module::in_error_state());

        // RNG error wipes outputs.
        let mut failing = ScriptRng::failing(0);
        sk.fill(0xee);
        pk.fill(0xff);
        let err = generate::<C, _>(&mut failing, &mut sk, &mut pk).unwrap_err();
        assert_eq!(
            err.kind(),
            ic_core::ErrorKind::EntropyFailure,
            "{}",
            C::NAME
        );
        assert!(sk.iter().all(|&b| b == 0));
        assert!(pk.iter().all(|&b| b == 0));

        // Bad lengths return InvalidLength without touching RNG.
        let mut untouched = ScriptRng::constant(1);
        for (slen, plen) in [
            (sk_len - 1, pk_len),
            (sk_len + 1, pk_len),
            (sk_len, pk_len - 1),
            (sk_len, pk_len + 1),
        ] {
            let mut s = std::vec![0u8; slen];
            let mut p = std::vec![0u8; plen];
            let err = generate::<C, _>(&mut untouched, &mut s, &mut p).unwrap_err();
            assert_eq!(err.kind(), ic_core::ErrorKind::InvalidLength);
        }
        assert_eq!(untouched.calls, 0);

        // Pairwise consistency test accepts matching pairs and rejects
        // crossed or bit-flipped pairs.
        let mut sk_a = std::vec![0u8; sk_len];
        let mut pk_a = std::vec![0u8; pk_len];
        let mut sk_b = std::vec![0u8; sk_len];
        let mut pk_b = std::vec![0u8; pk_len];
        let mut two = std::vec![0u8; sk_len];
        two[sk_len - 1] = 2;
        generate::<C, _>(
            &mut ScriptRng::sequence(std::vec![one]),
            &mut sk_a,
            &mut pk_a,
        )
        .unwrap();
        generate::<C, _>(
            &mut ScriptRng::sequence(std::vec![two]),
            &mut sk_b,
            &mut pk_b,
        )
        .unwrap();
        pairwise_consistency::<C>(&sk_a, &pk_a).unwrap();
        pairwise_consistency::<C>(&sk_b, &pk_b).unwrap();
        assert_eq!(
            pairwise_consistency::<C>(&sk_a, &pk_b).unwrap_err().kind(),
            ic_core::ErrorKind::SelfTestFailed
        );
        let mut flipped = pk_a.clone();
        flipped[1] ^= 1;
        assert_eq!(
            pairwise_consistency::<C>(&sk_a, &flipped)
                .unwrap_err()
                .kind(),
            ic_core::ErrorKind::SelfTestFailed
        );
    }

    #[test]
    fn ecdsa_generate_rejection_sampling_and_pct() {
        test_ecdsa_generate_for::<P256>();
        test_ecdsa_generate_for::<P384>();
        test_ecdsa_generate_for::<crate::p521::P521>();
    }

    #[test]
    fn p521_ecdsa_generate_masks_top_seven_unused_bits() {
        let mut draw_fe = std::vec![0x55u8; 66];
        draw_fe[0] = 0xfe;
        let mut rng = ScriptRng::sequence(std::vec![draw_fe.clone()]);
        let mut sk = [0u8; 66];
        let mut pk = [0u8; 133];
        crate::p521::EcdsaP521Sha512::generate(&mut rng, &mut sk, &mut pk).unwrap();
        assert_eq!(rng.calls, 1);
        assert_eq!(sk[0], 0x00);
        assert_eq!(&sk[1..], &draw_fe[1..]);

        let mut draw_ff = std::vec![0x11u8; 66];
        draw_ff[0] = 0xff;
        let mut rng = ScriptRng::sequence(std::vec![draw_ff.clone()]);
        crate::p521::EcdsaP521Sha512::generate(&mut rng, &mut sk, &mut pk).unwrap();
        assert_eq!(rng.calls, 1);
        assert_eq!(sk[0], 0x01);
        assert_eq!(&sk[1..], &draw_ff[1..]);
    }
}
