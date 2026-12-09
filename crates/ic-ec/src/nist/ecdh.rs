//! SP 800-56A elliptic-curve Diffie-Hellman over the NIST prime curves.
//!
//! The shared secret is the x-coordinate of `[d]Q`, as SP 800-56A §5.7.1.2
//! specifies. It is **not** a key: it is a field element that must go through a
//! KDF before use. The ontology records that as a `serious` constraint.

use super::arith::{Field, Wiped};
use super::gentable::{Comb, HasGeneratorTable};
use super::point::{AffinePoint, Curve, Point};
use ic_core::traits::RandomSource;
use ic_core::{ensure, Result, Zeroize, Zeroizing};

/// Bytes of stack below each operation on the private key scrubbed on
/// return, in hosted builds (`ic_core::stack_scrub`), for a curve of at most
/// 256 bits. The deepest secret-dependent byte any of them left below its
/// caller, measured on x86-64 on every P-256 path (AVX-512 IFMA, MULX/ADX,
/// portable 64-bit, 32-bit limbs), secp256k1 and brainpoolP256r1, was 11471
/// bytes (`agree` on P-256); 8 KiB does not clear it and 16 KiB does
/// (docs/CONSTANT_TIME.md, "Stack scrubbing after the other elliptic-curve
/// operations").
/// Debug builds (`debug_assertions`, unoptimised by default) scrub 32 KiB
/// instead, to match their larger frames (docs/CONSTANT_TIME.md, "Debug
/// builds scrub deeper").
#[cfg(all(feature = "std", not(debug_assertions)))]
const STACK_SCRUB_256: usize = 16384;
#[cfg(all(feature = "std", debug_assertions))]
const STACK_SCRUB_256: usize = 32768;

/// As [`STACK_SCRUB_256`], for the wider curves: P-384, P-521 and
/// brainpoolP384r1 and P512r1. The deepest byte measured was 21487 (`agree`
/// on P-384); 16 KiB does not clear it and 32 KiB does.
#[cfg(feature = "std")]
const STACK_SCRUB_WIDE: usize = 32768;

/// Overwrite the dead frames an operation on the private key left, sized
/// for `C`, in hosted builds; nothing without `std`, where a 16 or 32 KiB
/// frame does not belong on a constrained stack. The branch is on a
/// constant and folds away.
#[inline(always)]
fn scrub_stack<C: Curve>() {
    #[cfg(feature = "std")]
    if C::FIELD_BYTES <= 32 {
        ic_core::stack_scrub::<STACK_SCRUB_256>();
    } else {
        ic_core::stack_scrub::<STACK_SCRUB_WIDE>();
    }
}

/// Load and validate a private scalar.
fn load_scalar<C: Curve>(bytes: &[u8]) -> Result<C::Scalar> {
    ensure!(
        bytes.len() == C::SCALAR_BYTES,
        InvalidLength,
        "ecdh private key"
    );
    let d = C::scalar_from_slice(bytes).ok_or(ic_core::err!(
        InvalidParameter,
        "ecdh private key is not less than n"
    ))?;
    ensure!(
        !bool::from(d.is_zero()),
        InvalidParameter,
        "ecdh private key must not be zero"
    );
    Ok(d)
}

/// Maximum candidate draws before declaring entropy failure.
///
/// One draw's rejection probability is below `2^-32` on P-256, `2^-192` on
/// P-384, and `2^-260` on P-521 (after masking the seven unused top bits), so
/// 64 consecutive rejections indicates a stuck or broken RNG.
const MAX_KEYGEN_ATTEMPTS: usize = 64;

/// Widest scalar across the NIST prime curves (P-521: 66 bytes).
const MAX_SCALAR: usize = 66;

/// Sample a uniform private scalar `d` in `[1, n - 1]` by rejection sampling
/// (FIPS 186-5 Appendix A.2.2 / SP 800-56A §5.6.1.2.2), writing its canonical
/// big-endian encoding into `private_out`.
///
/// Out of line so its frame and candidate buffer live below the caller where
/// stack scrubbing reaches; the candidate buffer is also wrapped in
/// [`Zeroizing`] and explicitly wiped on every rejection so no rejected
/// candidate stays in dead stack even without `std`.
#[inline(never)]
pub(super) fn sample_private_key<C: Curve, R: RandomSource + ?Sized>(
    rng: &mut R,
    private_out: &mut [u8],
) -> Result<()> {
    let n = C::SCALAR_BYTES;
    debug_assert!(n <= MAX_SCALAR);
    debug_assert_eq!(private_out.len(), n);
    let unused_bits = 8 * n - C::ORDER_BITS;
    let order = C::Scalar::MODULUS_BYTES;
    let order = order.as_ref();

    let mut cand = Zeroizing::new([0u8; MAX_SCALAR]);
    for _ in 0..MAX_KEYGEN_ATTEMPTS {
        rng.fill(&mut cand.get_mut()[..n])?;
        if unused_bits != 0 {
            cand.get_mut()[0] &= 0xffu8 >> unused_bits;
        }
        // Constant-time range check: `1 <= d <= n - 1`. Both predicates are
        // evaluated unconditionally and folded into one `Choice` before
        // branching on acceptance so timing never distinguishes zero from
        // `>= n`.
        let non_zero = ic_core::ct::is_zero(&cand.get()[..n]).not();
        let below_n = ic_core::ct::lt_be(&cand.get()[..n], order);
        if bool::from(non_zero.and(below_n)) {
            private_out.copy_from_slice(&cand.get()[..n]);
            cand.get_mut().zeroize();
            return Ok(());
        }
        cand.get_mut().zeroize();
    }
    Err(ic_core::err!(
        EntropyFailure,
        "ec key generation: 64 candidate draws all out of range"
    ))
}

/// The pairwise consistency test for a generated key-agreement pair
/// (FIPS 140-3 §10.3.A.2 / SP 800-56A §5.6.2.1.4): recompute the public key
/// from `private_key` and compare it in constant time against `public_key`.
///
/// Does not enter the module error state itself so unit tests can exercise
/// mismatch rejection; [`generate`] wraps it in
/// [`ic_core::module::conditional_self_test`].
#[inline(never)]
fn pairwise_consistency<C: HasGeneratorTable>(private_key: &[u8], public_key: &[u8]) -> Result<()> {
    let len = 1 + 2 * C::FIELD_BYTES;
    ensure!(
        public_key.len() == len,
        SelfTestFailed,
        "ecdh key pair failed its pairwise consistency test; the key is withheld"
    );
    let mut again = [0u8; 1 + 2 * MAX_SCALAR];
    public_key_unscrubbed::<C>(private_key, &mut again[..len]).map_err(|_| {
        ic_core::err!(
            SelfTestFailed,
            "ecdh key pair failed its pairwise consistency test; the key is withheld"
        )
    })?;
    ensure!(
        ic_core::ct::verify(&again[..len], public_key),
        SelfTestFailed,
        "ecdh key pair failed its pairwise consistency test; the key is withheld"
    );
    Ok(())
}

/// Generate an ECDH key pair by rejection sampling onto `[1, n - 1]`
/// (FIPS 186-5 Appendix A.2.2 / SP 800-56A §5.6.1.2.2).
///
/// Writes the big-endian private scalar into `private_out` and the SEC1
/// uncompressed public key into `public_out`. Runs the FIPS 140-3 §10.3.A.2
/// pairwise consistency test before returning; a consistency failure enters
/// the module error state (`SelfTestFailed`). On any error after length
/// checks, both output buffers are wiped.
pub fn generate<C: HasGeneratorTable, R: RandomSource + ?Sized>(
    rng: &mut R,
    private_out: &mut [u8],
    public_out: &mut [u8],
) -> Result<()> {
    ic_core::module::operational()?;
    ensure!(
        private_out.len() == C::SCALAR_BYTES,
        InvalidLength,
        "ecdh private key buffer"
    );
    ensure!(
        public_out.len() == 1 + 2 * C::FIELD_BYTES,
        InvalidLength,
        "ecdh public key buffer"
    );
    let sampled = sample_private_key::<C, R>(rng, private_out);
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
    scrub_stack::<C>();
    outcome
}

/// Compute the public key, SEC1 uncompressed.
pub fn public_key<C: HasGeneratorTable>(private_key: &[u8], out: &mut [u8]) -> Result<()> {
    ic_core::module::operational()?;
    ensure!(
        out.len() == 1 + 2 * C::FIELD_BYTES,
        InvalidLength,
        "ecdh public key buffer"
    );
    let outcome = public_key_unscrubbed::<C>(private_key, out);
    scrub_stack::<C>();
    outcome
}

/// `public_key` after its checks: the scalar and the multiplication live in
/// this frame and below it, where `scrub_stack` reaches once it returns.
#[inline(never)]
fn public_key_unscrubbed<C: HasGeneratorTable>(private_key: &[u8], out: &mut [u8]) -> Result<()> {
    let d = Wiped::new(load_scalar::<C>(private_key)?);
    let q = Point::<C>::mul_generator(&d)
        .to_affine()
        .ok_or(ic_core::err!(Internal, "public key is the identity"))?;
    // The length was checked above, so this can only fail if that check
    // and the encoder disagree. Propagating it keeps such a drift loud
    // rather than silently returning success with nothing written.
    ensure!(
        q.write_uncompressed(out),
        Internal,
        "public key buffer length disagrees with the encoder"
    );
    Ok(())
}

/// Compute the public key, SEC1 compressed.
pub fn public_key_compressed<C: HasGeneratorTable>(
    private_key: &[u8],
    out: &mut [u8],
) -> Result<()> {
    ic_core::module::operational()?;
    ensure!(
        out.len() == 1 + C::FIELD_BYTES,
        InvalidLength,
        "ecdh compressed key buffer"
    );
    let outcome = public_key_compressed_unscrubbed::<C>(private_key, out);
    scrub_stack::<C>();
    outcome
}

/// `public_key_compressed` after its checks, in its own frame as
/// [`public_key_unscrubbed`] is.
#[inline(never)]
fn public_key_compressed_unscrubbed<C: HasGeneratorTable>(
    private_key: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let d = Wiped::new(load_scalar::<C>(private_key)?);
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

/// Compute the shared secret: the x-coordinate of `[d]Q`.
pub fn agree<C: Curve>(private_key: &[u8], peer_public_key: &[u8], out: &mut [u8]) -> Result<()> {
    ic_core::module::operational()?;
    ensure!(
        out.len() == C::FIELD_BYTES,
        InvalidLength,
        "ecdh shared secret buffer"
    );
    let outcome = agree_unscrubbed::<C>(private_key, peer_public_key, out);
    scrub_stack::<C>();
    outcome
}

/// `agree` after its checks, in its own frame as [`public_key_unscrubbed`]
/// is.
#[inline(never)]
fn agree_unscrubbed<C: Curve>(
    private_key: &[u8],
    peer_public_key: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let d = Wiped::new(load_scalar::<C>(private_key)?);
    let q = load_peer::<C>(peer_public_key)?;
    finish(Point::<C>::from_affine(&q).mul_scalar(&d), out)
}

/// Validate a peer's public key without using it: the checks [`agree`]
/// makes before its scalar multiplication, and nothing else.
///
/// For a protocol whose private key is held elsewhere -- a secure element or
/// an HSM that performs the multiplication itself -- so that the point is
/// refused here, before it is sent there. SEC1 compressed or uncompressed;
/// refuses with `InvalidParameter` the wrong length or tag, a coordinate not
/// below `p`, a point not on the curve, and the identity.
pub fn validate_public_key<C: Curve>(peer_public_key: &[u8]) -> Result<()> {
    ic_core::module::operational()?;
    load_peer::<C>(peer_public_key).map(|_| ())
}

/// Decode and validate a peer's public key.
///
/// SP 800-56A full public-key validation: the decoder checks that each
/// coordinate is below `p` and the point is on the curve, and refuses the
/// identity, which has no encoding; every NIST prime curve has cofactor 1, so
/// there is no small subgroup left to land in.
fn load_peer<C: Curve>(peer_public_key: &[u8]) -> Result<AffinePoint<C>> {
    AffinePoint::<C>::from_sec1(peer_public_key).ok_or(ic_core::err!(
        InvalidParameter,
        "ecdh peer public key is not a valid curve point"
    ))
}

/// Write the shared secret, the affine x-coordinate of `shared`, into `out`,
/// whose length the caller has checked. The coordinate and its encoding are
/// wiped once copied, which matters without `std`, where no scrub follows.
fn finish<C: Curve>(shared: Point<C>, out: &mut [u8]) -> Result<()> {
    let x = Wiped::new(shared.to_affine_x().ok_or(ic_core::err!(
        InvalidParameter,
        "ecdh key agreement produced the identity"
    ))?);
    let mut bytes = x.to_bytes();
    out.copy_from_slice(bytes.as_ref());
    bytes.as_mut().zeroize();
    Ok(())
}

/// A peer's public key, decoded, validated and expanded once, for key
/// agreement with it many times.
///
/// `agree` decodes and validates the peer's SEC1 encoding and builds a
/// window of its multiples on every call. This does that once, in
/// [`Self::new`], and keeps more than one window: the multiples of the point
/// at four spacings across the scalar, which [`Self::agree`] combines so that
/// it needs a quarter of the doublings. Each agreement through it took about
/// 40 percent of the time of one through `agree` on P-256, P-384 and P-521
/// alike (x86-64); building it costs about one agreement. It pays for a key
/// that is used more than once: a server's static key, a peer's certificate
/// key, a long-lived session.
///
/// It holds only the public key's multiples, and nothing secret, so nothing
/// is wiped. The private key, the scalar and the shared secret are handled as
/// in `agree`: the same decoding, the same selection without indexing, the
/// same affine conversion. Nothing is allocated; it is 64 affine points, about
/// 4 KiB for P-256, 6 KiB for P-384 and 9 KiB for P-521.
pub struct PreparedPublicKey<C: Curve> {
    comb: Comb<C>,
}

impl<C: Curve> PreparedPublicKey<C> {
    /// Decode, validate and expand a peer's public key, SEC1 compressed or
    /// uncompressed.
    ///
    /// Refuses, with `InvalidParameter`, an encoding `agree` would refuse:
    /// the wrong length or tag, a coordinate not below `p`, or a point not on
    /// the curve. Refuses with `ModuleErrorState` once the module has failed.
    pub fn new(peer_public_key: &[u8]) -> Result<Self> {
        ic_core::module::operational()?;
        let q = load_peer::<C>(peer_public_key)?;
        Ok(Self {
            comb: Comb::new(&Point::from_affine(&q)),
        })
    }

    /// The shared secret with this peer: the x-coordinate of `[d]Q`, as
    /// `agree` computes it, written into `out`.
    ///
    /// `out` must be the field's width. The private key is checked as
    /// `agree` checks it. Refuses with `ModuleErrorState` once the module
    /// has failed, even for a key prepared before.
    pub fn agree(&self, private_key: &[u8], out: &mut [u8]) -> Result<()> {
        ic_core::module::operational()?;
        ensure!(
            out.len() == C::FIELD_BYTES,
            InvalidLength,
            "ecdh shared secret buffer"
        );
        let outcome = self.agree_unscrubbed(private_key, out);
        scrub_stack::<C>();
        outcome
    }

    /// `agree` after its checks, in its own frame as the one-shot
    /// `agree`'s work is, so that the scrub reaches it.
    #[inline(never)]
    fn agree_unscrubbed(&self, private_key: &[u8], out: &mut [u8]) -> Result<()> {
        let d = Wiped::new(load_scalar::<C>(private_key)?);
        finish(self.comb.mul(&d), out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nist::gentable::{comb_span, TEETH};
    use crate::p256::P256;
    use crate::p384::P384;
    use crate::p521::P521;
    use std::vec::Vec;

    /// A byte stream from a 64-bit state: enough to vary every digit.
    struct Stream(u64);

    impl Stream {
        fn fill(&mut self, out: &mut [u8]) {
            for b in out {
                self.0 = self
                    .0
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (self.0 >> 56) as u8;
            }
        }
    }

    /// A valid private key: random bytes, reduced, never zero.
    fn private_key<C: HasGeneratorTable>(s: &mut Stream) -> Vec<u8> {
        let mut bytes = C::Scalar::zero_bytes();
        loop {
            s.fill(bytes.as_mut());
            if C::scalar_from_slice(bytes.as_ref()).is_some_and(|k| !bool::from(k.is_zero())) {
                return bytes.as_ref().to_vec();
            }
        }
    }

    fn public<C: HasGeneratorTable>(sk: &[u8], compressed: bool) -> Vec<u8> {
        let f = C::FIELD_BYTES;
        if compressed {
            let mut pk = std::vec![0u8; 1 + f];
            public_key_compressed::<C>(sk, &mut pk).unwrap();
            pk
        } else {
            let mut pk = std::vec![0u8; 1 + 2 * f];
            public_key::<C>(sk, &mut pk).unwrap();
            pk
        }
    }

    /// Scalars at the edges of the recoding and of the range: `1..=40` and
    /// `n - 40..=n - 1`, where the last steps' additions meet their
    /// exceptional cases if they are going to; and fills that make every
    /// digit carry, or none, or alternate.
    fn edge_scalars<C: Curve>() -> Vec<C::Scalar> {
        let mut out = Vec::new();
        let (mut small, mut minus) = (C::Scalar::ZERO, C::Scalar::ZERO);
        for _ in 0..40 {
            small = small.add(&C::Scalar::ONE);
            minus = minus.sub(&C::Scalar::ONE);
            out.push(small);
            out.push(minus);
        }
        for fill in [0x88u8, 0x77, 0x99, 0xff, 0x0f, 0xf0, 0x5a, 0x84, 0x10] {
            let mut bytes = C::Scalar::zero_bytes();
            for b in bytes.as_mut() {
                *b = fill;
            }
            out.push(C::Scalar::from_bytes_reduced(&bytes));
        }
        // One digit set in each window and nothing else, and the largest
        // window boundary minus one: 32^(c*m) and 32^(c*m) - 1.
        let m = comb_span::<C>();
        for c in 1..TEETH {
            let mut p = C::Scalar::ONE;
            for _ in 0..5 * c * m {
                p = p.add(&p);
            }
            out.push(p);
            out.push(p.sub(&C::Scalar::ONE));
            out.push(p.neg());
        }
        out
    }

    /// The comb against the ladder, which shares nothing with it but the
    /// group law, on the generator and another point, for every edge scalar.
    fn comb_agrees_with_the_ladder<C: HasGeneratorTable>() -> usize {
        let mut checked = 0;
        let g = Point::<C>::generator();
        let other = g.mul_scalar_ladder(&C::Scalar::ONE.add(&C::Scalar::ONE).neg());
        for p in [g, other] {
            let comb = Comb::new(&p);
            for k in edge_scalars::<C>() {
                let want = p.mul_scalar_ladder(&k);
                assert!(bool::from(comb.mul(&k).ct_eq(&want)), "{}", C::NAME);
                checked += 1;
            }
        }
        checked
    }

    /// Scalars on which an addition at the last position meets its
    /// exceptional case, so that only the complete addition gets them right.
    ///
    /// At the last position the accumulator before window `c`'s digit is
    /// `k - sum_(c' >= c) d_(c'm) 32^(c'm)` and the entry is `d_(cm) 32^(cm)`,
    /// so they are the same point when `k = 2 d_(cm) 32^(cm) +
    /// sum_(c' > c) d_(c'm) 32^(c'm) mod n` and the recoding of that `k`
    /// really has those digits. This searches window 1 for them, over every
    /// digit and every pair of digits above, keeps the ones the recoding
    /// confirms, and returns up to `max`.
    fn exceptional_scalars<C: Curve>(max: usize) -> Vec<C::Scalar> {
        use crate::nist::gentable::{digit_count, signed_digits_w};
        let m = comb_span::<C>();
        let n = digit_count(C::SCALAR_BYTES, 5);
        // 32^(c*m) for each window, and its multiples by -16..=16.
        let mut base = Vec::new();
        let mut p = C::Scalar::ONE;
        for _ in 0..TEETH {
            base.push(p);
            for _ in 0..5 * m {
                p = p.add(&p);
            }
        }
        let multiples = |b: C::Scalar| {
            let mut out = Vec::new();
            let mut acc = b.neg().add(&b.neg()).add(&b.neg()).add(&b.neg());
            for _ in 0..2 {
                acc = acc.add(&acc);
            }
            // acc = -16 b; step up by b to +16 b.
            for _ in 0..33 {
                out.push(acc);
                acc = acc.add(&b);
            }
            out
        };
        let (b1, b2, b3) = (multiples(base[1]), multiples(base[2]), multiples(base[3]));
        let mut found = Vec::new();
        for (di, d) in (-16i8..=16).enumerate() {
            if d == 0 {
                continue;
            }
            for (r2i, r2) in (-16i8..=16).enumerate() {
                for (r3i, r3) in (-16i8..=16).enumerate() {
                    let k = b1[di].add(&b1[di]).add(&b2[r2i]).add(&b3[r3i]);
                    let digits = signed_digits_w(k.to_bytes().as_ref(), 5);
                    let top = |c: usize| if c * m < n { digits[c * m] } else { 0 };
                    if top(1) == d && top(2) == r2 && top(3) == r3 && !bool::from(k.is_zero()) {
                        found.push(k);
                        if found.len() == max {
                            return found;
                        }
                    }
                }
            }
        }
        found
    }

    /// Every secret ECDH holds in its own frames as a ring element -- the
    /// private scalar, and in `finish` the shared x-coordinate -- is wiped
    /// as it leaves scope, on a refusal after the scalar is loaded too: the
    /// count of `Wiped` drops is the count of guarded values, and each found
    /// its value zero after the wipe.
    #[cfg(feature = "std")]
    fn secrets_are_wiped<C: HasGeneratorTable>() {
        use crate::nist::arith::wiped_probe;
        let mut s = Stream(7);
        let sk = private_key::<C>(&mut s);
        let peer = public::<C>(&private_key::<C>(&mut s), false);
        let mut out = std::vec![0u8; C::FIELD_BYTES];
        let mut pk = std::vec![0u8; 1 + 2 * C::FIELD_BYTES];
        let mut pkc = std::vec![0u8; 1 + C::FIELD_BYTES];

        wiped_probe::reset();
        public_key::<C>(&sk, &mut pk).unwrap();
        assert_eq!(wiped_probe::snapshot(), (1, 0), "{} public_key", C::NAME);
        wiped_probe::reset();
        public_key_compressed::<C>(&sk, &mut pkc).unwrap();
        assert_eq!(wiped_probe::snapshot(), (1, 0), "{} compressed", C::NAME);
        wiped_probe::reset();
        agree::<C>(&sk, &peer, &mut out).unwrap();
        assert_eq!(wiped_probe::snapshot(), (2, 0), "{} agree", C::NAME);
        let prepared = PreparedPublicKey::<C>::new(&peer).unwrap();
        wiped_probe::reset();
        prepared.agree(&sk, &mut out).unwrap();
        assert_eq!(wiped_probe::snapshot(), (2, 0), "{} prepared", C::NAME);

        // The scalar is loaded before the peer's point is refused.
        let mut bad = peer.clone();
        bad[1] ^= 1;
        wiped_probe::reset();
        assert!(agree::<C>(&sk, &bad, &mut out).is_err());
        assert_eq!(wiped_probe::snapshot(), (1, 0), "{} refused", C::NAME);
    }

    #[test]
    #[cfg(feature = "std")]
    fn key_agreement_wipes_its_secrets() {
        secrets_are_wiped::<P256>();
        secrets_are_wiped::<P384>();
        secrets_are_wiped::<P521>();
    }

    #[test]
    fn the_comb_is_right_where_only_the_complete_addition_is() {
        fn run<C: HasGeneratorTable>() -> usize {
            let g = Point::<C>::generator();
            let comb = Comb::new(&g);
            let scalars = exceptional_scalars::<C>(8);
            for k in &scalars {
                let want = g.mul_scalar_ladder(k);
                assert!(bool::from(comb.mul(k).ct_eq(&want)), "{}", C::NAME);
            }
            scalars.len()
        }
        assert_eq!(run::<P256>(), 8);
        assert_eq!(run::<P384>(), 8);
        assert_eq!(run::<P521>(), 8);
    }

    #[test]
    fn the_comb_agrees_with_the_ladder_on_edge_scalars() {
        let checked = comb_agrees_with_the_ladder::<P256>()
            + comb_agrees_with_the_ladder::<P384>()
            + comb_agrees_with_the_ladder::<P521>();
        assert_eq!(checked, 2 * 3 * (80 + 9 + 3 * (TEETH - 1)));
    }

    /// The bound `Comb::mul`'s incomplete additions rest on: every entry is
    /// below `2^(ORDER_BITS - 3)` in magnitude, `16 * 32^((TEETH - 1) * m)`,
    /// and the complete additions fall exactly on the steps the comment
    /// there names.
    fn entries_are_small<C: Curve>() -> usize {
        let m = comb_span::<C>();
        assert!(5 * (TEETH - 1) * m + 4 <= C::ORDER_BITS - 3, "{}", C::NAME);
        let n = super::super::gentable::digit_count(C::SCALAR_BYTES, 5);
        (0..m).filter(|j| 5 * (n - j) >= C::ORDER_BITS).count()
    }

    #[test]
    fn comb_entries_are_small_against_the_order() {
        assert_eq!(entries_are_small::<P256>(), 1);
        assert_eq!(entries_are_small::<P384>(), 1);
        assert_eq!(entries_are_small::<P521>(), 2);
    }

    /// The prepared key against `agree`, byte for byte, for random keys on
    /// both sides, each peer given compressed and uncompressed.
    fn prepared_matches_unprepared<C: HasGeneratorTable>(seed: u64, rounds: usize) -> usize {
        let mut s = Stream(seed);
        let f = C::FIELD_BYTES;
        let mut checked = 0;
        for _ in 0..rounds {
            let peer = public::<C>(&private_key::<C>(&mut s), false);
            let peer_c = public::<C>(&private_key::<C>(&mut s), true);
            for pk in [&peer, &peer_c] {
                let prepared = PreparedPublicKey::<C>::new(pk).unwrap();
                for _ in 0..3 {
                    let sk = private_key::<C>(&mut s);
                    let (mut want, mut got) = (std::vec![0u8; f], std::vec![0u8; f]);
                    agree::<C>(&sk, pk, &mut want).unwrap();
                    prepared.agree(&sk, &mut got).unwrap();
                    assert_eq!(want, got, "{}", C::NAME);
                    checked += 1;
                }
            }
        }
        checked
    }

    #[test]
    fn prepared_agreement_matches_unprepared_on_random_keys() {
        let checked = prepared_matches_unprepared::<P256>(1, 40)
            + prepared_matches_unprepared::<P384>(2, 40)
            + prepared_matches_unprepared::<P521>(3, 10);
        assert_eq!(checked, 6 * 90);
    }

    /// Both sides of an exchange, one prepared and one not, and the edge
    /// private keys, `1` and `n - 1`, against the peer's own public key.
    fn prepared_edges<C: HasGeneratorTable>() {
        let f = C::FIELD_BYTES;
        let mut s = Stream(7);
        let peer_sk = private_key::<C>(&mut s);
        let peer = public::<C>(&peer_sk, false);
        let prepared = PreparedPublicKey::<C>::new(&peer).unwrap();
        for k in edge_scalars::<C>() {
            let sk = k.to_bytes();
            let (mut want, mut got) = (std::vec![0u8; f], std::vec![0u8; f]);
            agree::<C>(sk.as_ref(), &peer, &mut want).unwrap();
            prepared.agree(sk.as_ref(), &mut got).unwrap();
            assert_eq!(want, got, "{}", C::NAME);
            // The other direction, from the private key's own public key.
            let mut back = std::vec![0u8; f];
            agree::<C>(&peer_sk, &public::<C>(sk.as_ref(), false), &mut back).unwrap();
            assert_eq!(back, got, "{}", C::NAME);
        }
        // `[1]Q` is `Q`: the secret is the peer's own x-coordinate.
        let mut one = C::Scalar::zero_bytes();
        let last = one.as_ref().len() - 1;
        one.as_mut()[last] = 1;
        let mut got = std::vec![0u8; f];
        prepared.agree(one.as_ref(), &mut got).unwrap();
        assert_eq!(got, peer[1..1 + f]);
    }

    #[test]
    fn prepared_agreement_handles_edge_private_keys() {
        prepared_edges::<P256>();
        prepared_edges::<P384>();
        prepared_edges::<P521>();
    }

    /// Everything `agree` refuses in a public key, `new` refuses; and
    /// `agree` on a prepared key refuses what `agree` refuses in a private
    /// key and an output buffer.
    fn prepared_refusals<C: HasGeneratorTable>() {
        let f = C::FIELD_BYTES;
        let mut s = Stream(11);
        let sk = private_key::<C>(&mut s);
        let good = public::<C>(&private_key::<C>(&mut s), false);
        let good_c = public::<C>(&private_key::<C>(&mut s), true);

        let mut bad: Vec<Vec<u8>> = std::vec![
            Vec::new(),
            std::vec![0u8],
            std::vec![0u8; 1 + 2 * f],
            good[..good.len() - 1].to_vec(),
        ];
        let mut longer = good.clone();
        longer.push(0);
        bad.push(longer);
        for tag in [0x00u8, 0x01, 0x05, 0x06, 0x07] {
            let mut b = good.clone();
            b[0] = tag;
            bad.push(b);
        }
        // Off the curve: y changed.
        let mut b = good.clone();
        b[2 * f] ^= 1;
        bad.push(b);
        // A coordinate equal to p, and all ones: not below p.
        let p_bytes = {
            let mut bytes = C::Field::ZERO.sub(&C::Field::ONE).to_bytes();
            // p - 1, plus one, as big-endian bytes.
            let raw = bytes.as_mut();
            let mut i = raw.len();
            loop {
                i -= 1;
                let (v, carry) = raw[i].overflowing_add(1);
                raw[i] = v;
                if !carry {
                    break;
                }
            }
            raw.to_vec()
        };
        for coord in [p_bytes.clone(), std::vec![0xffu8; f]] {
            let mut x = good.clone();
            x[1..1 + f].copy_from_slice(&coord);
            bad.push(x);
            let mut y = good.clone();
            y[1 + f..].copy_from_slice(&coord);
            bad.push(y);
            let mut c = good_c.clone();
            c[1..].copy_from_slice(&coord);
            bad.push(c);
        }
        // A compressed x with no point on the curve: some x in 1.. whose
        // right-hand side is a non-residue.
        let mut x = C::Field::ONE;
        loop {
            let rhs = C::curve_rhs(&x);
            let root = C::sqrt(&rhs);
            if root.square() != rhs {
                break;
            }
            x = x.add(&C::Field::ONE);
        }
        let mut c = std::vec![0x02u8];
        c.extend_from_slice(x.to_bytes().as_ref());
        bad.push(c);

        let mut out = std::vec![0u8; f];
        for b in &bad {
            assert!(
                agree::<C>(&sk, b, &mut out).is_err(),
                "{}: agree accepted {b:02x?}",
                C::NAME
            );
            assert!(
                PreparedPublicKey::<C>::new(b).is_err(),
                "{}: new accepted {b:02x?}",
                C::NAME
            );
            assert_eq!(
                validate_public_key::<C>(b).unwrap_err().kind(),
                ic_core::ErrorKind::InvalidParameter,
                "{}: validate accepted {b:02x?}",
                C::NAME
            );
        }
        // What agree accepts, validation accepts.
        validate_public_key::<C>(&good).unwrap();
        validate_public_key::<C>(&good_c).unwrap();

        let prepared = PreparedPublicKey::<C>::new(&good).unwrap();
        let zero = std::vec![0u8; C::SCALAR_BYTES];
        let n_bytes = {
            // n itself: n - 1, plus one.
            let mut bytes = C::Scalar::ONE.neg().to_bytes();
            let raw = bytes.as_mut();
            let mut i = raw.len();
            loop {
                i -= 1;
                let (v, carry) = raw[i].overflowing_add(1);
                raw[i] = v;
                if !carry {
                    break;
                }
            }
            raw.to_vec()
        };
        for k in [
            zero,
            n_bytes,
            std::vec![0xffu8; C::SCALAR_BYTES],
            sk[1..].to_vec(),
        ] {
            assert!(prepared.agree(&k, &mut out).is_err(), "{}", C::NAME);
            assert!(agree::<C>(&k, &good, &mut out).is_err(), "{}", C::NAME);
        }
        assert!(prepared.agree(&sk, &mut std::vec![0u8; f - 1]).is_err());
        assert!(prepared.agree(&sk, &mut std::vec![0u8; f + 1]).is_err());
    }

    #[test]
    fn prepared_keys_refuse_what_agree_refuses() {
        prepared_refusals::<P256>();
        prepared_refusals::<P384>();
        prepared_refusals::<P521>();
    }

    /// Deterministic scripted RNG for testing FIPS 186-5 A.2.2 rejection
    /// sampling: yields queued draws in order, or repeats the last/fallback
    /// byte pattern, and counts total `fill` calls.
    struct ScriptRng {
        draws: Vec<Vec<u8>>,
        pos: usize,
        fallback: Option<u8>,
        fail_after: Option<usize>,
        calls: usize,
    }

    impl ScriptRng {
        fn sequence(draws: Vec<Vec<u8>>) -> Self {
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
                draws: Vec::new(),
                pos: 0,
                fallback: Some(byte),
                fail_after: None,
                calls: 0,
            }
        }

        fn failing(fail_after: usize) -> Self {
            Self {
                draws: Vec::new(),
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

    /// Add 1 to a big-endian byte string, returning the result.
    fn add_one_be(bytes: &[u8]) -> Vec<u8> {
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

    /// Subtract 1 from a nonzero big-endian byte string.
    fn sub_one_be(bytes: &[u8]) -> Vec<u8> {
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

    fn verify_modulus_bytes<C: Curve>() {
        let n_minus_1 = C::Scalar::ZERO.sub(&C::Scalar::ONE).to_bytes();
        let expected_n = add_one_be(n_minus_1.as_ref());
        assert_eq!(C::Scalar::MODULUS_BYTES.as_ref(), expected_n.as_slice());
    }

    fn test_ecdh_generate_for<C: HasGeneratorTable>() {
        verify_modulus_bytes::<C>();
        let sk_len = C::SCALAR_BYTES;
        let pk_len = 1 + 2 * C::FIELD_BYTES;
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
            zero.clone(),
            n_exact.clone(),
            n_plus_1.clone(),
            all_ff.clone(),
            one.clone(),
        ]);
        let mut sk = std::vec![0xaau8; sk_len];
        let mut pk = std::vec![0xbbu8; pk_len];
        generate::<C, _>(&mut rng, &mut sk, &mut pk).unwrap();
        assert_eq!(
            rng.calls,
            5,
            "{}: expected 4 rejections + 1 accept",
            C::NAME
        );
        assert_eq!(sk, one, "{}", C::NAME);
        let mut want_pk = std::vec![0u8; pk_len];
        public_key::<C>(&sk, &mut want_pk).unwrap();
        assert_eq!(pk, want_pk, "{}", C::NAME);

        // Reject n, then accept n - 1.
        let mut rng = ScriptRng::sequence(std::vec![n_exact.clone(), n_minus_1.clone()]);
        generate::<C, _>(&mut rng, &mut sk, &mut pk).unwrap();
        assert_eq!(rng.calls, 2, "{}", C::NAME);
        assert_eq!(sk, n_minus_1, "{}", C::NAME);
        public_key::<C>(&sk, &mut want_pk).unwrap();
        assert_eq!(pk, want_pk, "{}", C::NAME);

        // Retry exhaustion: stuck-zero RNG fails cleanly after 64 draws and
        // wipes both outputs without entering module error state.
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
        assert_eq!(stuck.calls, MAX_KEYGEN_ATTEMPTS, "{}", C::NAME);
        assert!(
            sk.iter().all(|&b| b == 0),
            "{}: private_out not wiped",
            C::NAME
        );
        assert!(
            pk.iter().all(|&b| b == 0),
            "{}: public_out not wiped",
            C::NAME
        );
        assert!(!ic_core::module::in_error_state());

        // RNG error wipes both outputs.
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

        // Bad slice lengths return InvalidLength without touching RNG.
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
        // mismatched or bit-flipped public keys.
        let mut sk_a = std::vec![0u8; sk_len];
        let mut pk_a = std::vec![0u8; pk_len];
        let mut sk_b = std::vec![0u8; sk_len];
        let mut pk_b = std::vec![0u8; pk_len];
        let mut two = std::vec![0u8; sk_len];
        two[sk_len - 1] = 2;
        let mut rng_a = ScriptRng::sequence(std::vec![one.clone()]);
        let mut rng_b = ScriptRng::sequence(std::vec![two.clone()]);
        generate::<C, _>(&mut rng_a, &mut sk_a, &mut pk_a).unwrap();
        generate::<C, _>(&mut rng_b, &mut sk_b, &mut pk_b).unwrap();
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

        // Two-party ECDH agreement round-trip with generated keys.
        let mut s1 = std::vec![0u8; C::FIELD_BYTES];
        let mut s2 = std::vec![0u8; C::FIELD_BYTES];
        agree::<C>(&sk_a, &pk_b, &mut s1).unwrap();
        agree::<C>(&sk_b, &pk_a, &mut s2).unwrap();
        assert_eq!(s1, s2, "{}", C::NAME);
    }

    #[test]
    fn ecdh_generate_rejection_sampling_and_pct() {
        test_ecdh_generate_for::<P256>();
        test_ecdh_generate_for::<P384>();
        test_ecdh_generate_for::<P521>();
    }

    #[test]
    fn p521_generate_masks_top_seven_unused_bits() {
        let order = <P521 as Curve>::Scalar::MODULUS_BYTES;
        // First byte 0xfe masks to 0x00 -> in range, accepted on first draw!
        let mut draw_fe = std::vec![0x33u8; 66];
        draw_fe[0] = 0xfe;
        let mut rng = ScriptRng::sequence(std::vec![draw_fe.clone()]);
        let mut sk = [0u8; 66];
        let mut pk = [0u8; 133];
        crate::p521::EcdhP521::generate(&mut rng, &mut sk, &mut pk).unwrap();
        assert_eq!(rng.calls, 1);
        assert_eq!(sk[0], 0x00);
        assert_eq!(&sk[1..], &draw_fe[1..]);

        // First byte 0xff with low tail below n masks to 0x01 || tail < n -> accepted on first draw!
        let mut draw_ff_ok = std::vec![0x00u8; 66];
        draw_ff_ok[0] = 0xff;
        draw_ff_ok[65] = 0x01;
        let mut rng = ScriptRng::sequence(std::vec![draw_ff_ok.clone()]);
        crate::p521::EcdhP521::generate(&mut rng, &mut sk, &mut pk).unwrap();
        assert_eq!(rng.calls, 1);
        assert_eq!(sk[0], 0x01);
        assert_eq!(&sk[1..], &draw_ff_ok[1..]);

        // First byte 0xfe with remaining bytes all zero masks to 0 -> rejected!
        // First byte 0xff with remaining bytes matching order[1..] masks to n -> rejected!
        let mut draw_masked_zero = std::vec![0x00u8; 66];
        draw_masked_zero[0] = 0xfe;
        let mut draw_masked_n = order.to_vec();
        draw_masked_n[0] = 0xff; // 0xff & 0x01 == 0x01 == order[0]
        let mut rng = ScriptRng::sequence(std::vec![
            draw_masked_zero,
            draw_masked_n,
            draw_ff_ok.clone(),
        ]);
        crate::p521::EcdhP521::generate(&mut rng, &mut sk, &mut pk).unwrap();
        assert_eq!(rng.calls, 3);
        assert_eq!(sk[0], 0x01);
        assert_eq!(&sk[1..], &draw_ff_ok[1..]);
    }

    #[cfg(not(ic_approved_only))]
    mod other_curves {
        use super::*;
        use crate::brainpool::p256r1::BrainpoolP256r1;
        use crate::brainpool::p384r1::BrainpoolP384r1;
        use crate::brainpool::p512r1::BrainpoolP512r1;
        use crate::secp256k1::Secp256k1;

        #[test]
        fn the_comb_and_prepared_keys_are_right_on_the_other_curves() {
            for entries in [
                entries_are_small::<Secp256k1>(),
                entries_are_small::<BrainpoolP256r1>(),
                entries_are_small::<BrainpoolP384r1>(),
                entries_are_small::<BrainpoolP512r1>(),
            ] {
                assert!(entries >= 1);
            }
            assert!(comb_agrees_with_the_ladder::<Secp256k1>() > 0);
            assert!(comb_agrees_with_the_ladder::<BrainpoolP256r1>() > 0);
            assert!(comb_agrees_with_the_ladder::<BrainpoolP384r1>() > 0);
            assert!(comb_agrees_with_the_ladder::<BrainpoolP512r1>() > 0);
            assert_eq!(prepared_matches_unprepared::<Secp256k1>(11, 10), 60);
            assert_eq!(prepared_matches_unprepared::<BrainpoolP256r1>(12, 10), 60);
            assert_eq!(prepared_matches_unprepared::<BrainpoolP384r1>(13, 6), 36);
            assert_eq!(prepared_matches_unprepared::<BrainpoolP512r1>(14, 4), 24);
            prepared_edges::<Secp256k1>();
            prepared_edges::<BrainpoolP256r1>();
            prepared_edges::<BrainpoolP384r1>();
            prepared_edges::<BrainpoolP512r1>();
            prepared_refusals::<Secp256k1>();
            prepared_refusals::<BrainpoolP256r1>();
            prepared_refusals::<BrainpoolP384r1>();
            prepared_refusals::<BrainpoolP512r1>();
        }

        #[test]
        fn the_comb_is_right_where_only_the_complete_addition_is_on_the_other_curves() {
            fn run<C: HasGeneratorTable>() {
                let g = Point::<C>::generator();
                let comb = Comb::new(&g);
                for k in &exceptional_scalars::<C>(8) {
                    assert!(
                        bool::from(comb.mul(k).ct_eq(&g.mul_scalar_ladder(k))),
                        "{}",
                        C::NAME
                    );
                }
            }
            run::<Secp256k1>();
            run::<BrainpoolP256r1>();
            run::<BrainpoolP384r1>();
            run::<BrainpoolP512r1>();
        }
    }
}
