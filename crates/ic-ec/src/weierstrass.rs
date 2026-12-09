//! One macro that instantiates the shared prime-curve machinery for a curve
//! that is not a NIST one: secp256k1 (`a = 0`) and the Brainpool `r1` curves
//! (`a` pseudo-random).
//!
//! The field, the group law, scalar multiplication, ECDSA with RFC 6979
//! nonces and ECDH are `crate::nist`'s, generic over [`Curve`]; this file only
//! wires a curve's constants to them and puts the public types on top, as
//! `p521.rs` does by hand for P-521. Nothing here is specialised to a prime:
//! the field is the generic constant-time Montgomery ring over the curve's
//! `p`, `n` is the scalar ring's modulus, and every secret-dependent step is
//! the one the NIST curves already run.
//!
//! [`Curve`]: crate::nist::point::Curve

/// Define a curve module's field, scalar ring, curve type, ECDSA and ECDH
/// types, their self-tests and a set of unit tests, in the module it is
/// invoked in.
macro_rules! weierstrass_curve {
    (
        curve: $curve:ident,
        name: $name:literal,
        limbs: $limbs:literal,
        bytes: $bytes:literal,
        order_bits: $order_bits:literal,
        window_entries: $entries:literal,
        a_form: $a_form:ident,
        // Everything below is little-endian 64-bit limbs.
        p: $p:expr,
        n: $n:expr,
        a: $a:expr,
        b: $b:expr,
        gx: $gx:expr,
        gy: $gy:expr,
        digest: $digest:ty,
        hmac: $hmac:ty,
        field_doc: $field_doc:literal,
        scalar_doc: $scalar_doc:literal,
        curve_doc: $curve_doc:literal,
        ecdsa: $ecdsa:ident,
        ecdsa_id: $ecdsa_id:literal,
        ecdsa_name: $ecdsa_name:literal,
        ecdsa_doc: $ecdsa_doc:literal,
        ecdh: $ecdh:ident,
        ecdh_id: $ecdh_id:literal,
        ecdh_name: $ecdh_name:literal,
        ecdh_doc: $ecdh_doc:literal,
        // The ECDSA known-answer test: a signature from a published set,
        // with its message, public key and where it came from.
        ecdsa_kat: { msg: $kat_msg:literal, public_key: $kat_pk:literal, signature: $kat_sig:literal $(,)? },
        // The ECDH known-answer test: a private key, a peer's public key and
        // the shared secret.
        ecdh_kat: { private_key: $kat_d:literal, peer: $kat_peer:literal, shared: $kat_z:literal $(,)? },
    ) => {
        use crate::mont_field;
        use crate::nist::arith::{sqrt_p3mod4, Field};
        use crate::nist::point::{ACoefficient, Curve};
        use crate::nist::{ecdh, ecdsa};
        use ic_core::traits::{Algorithm, KeyAgreement, SelfTest, SignatureScheme};
        use ic_core::{ensure, Result};

        /// The field modulus `p`, little-endian.
        const P: [u64; $limbs] = $p;
        /// The group order `n`, little-endian.
        const N: [u64; $limbs] = $n;

        mont_field!(Fp, $limbs, $bytes, P, $field_doc);
        mont_field!(Fn, $limbs, $bytes, N, $scalar_doc);

        #[doc = $curve_doc]
        #[derive(Debug, Clone, Copy)]
        pub struct $curve;

        // Its own generator table, with its own storage; see the macro, which
        // emits the table under `std` and the windowed multiplication without
        // it.
        crate::nist::gentable::generator_table_for!($curve, $entries);

        impl Curve for $curve {
            type Field = Fp;
            type Scalar = Fn;

            const NAME: &'static str = $name;
            const FIELD_BYTES: usize = $bytes;
            const SCALAR_BYTES: usize = $bytes;
            const ORDER_BITS: usize = $order_bits;

            const A_FORM: ACoefficient = ACoefficient::$a_form;
            const A: Fp = Fp::to_mont_const($a);
            const B: Fp = Fp::to_mont_const($b);
            const GX: Fp = Fp::to_mont_const($gx);
            const GY: Fp = Fp::to_mont_const($gy);

            /// `p = 3 mod 4`, so a square root is `x^((p+1)/4)`.
            fn sqrt(x: &Fp) -> Fp {
                sqrt_p3mod4(x, Fp::MODULUS, |v, e| v.pow(e))
            }

            fn field_from_slice(bytes: &[u8]) -> Option<Fp> {
                let mut b = [0u8; $bytes];
                if bytes.len() != $bytes {
                    return None;
                }
                b.copy_from_slice(bytes);
                Fp::from_bytes(&b)
            }

            #[inline]
            fn field_from_slice_public(bytes: &[u8]) -> Option<Fp> {
                let b: &[u8; $bytes] = bytes.try_into().ok()?;
                Fp::from_bytes_public(b)
            }

            fn scalar_from_slice(bytes: &[u8]) -> Option<Fn> {
                let mut b = [0u8; $bytes];
                if bytes.len() != $bytes {
                    return None;
                }
                b.copy_from_slice(bytes);
                let k = Fn::from_bytes(&b);
                // A private key's copy, wiped: without `std` nothing else clears it.
                ic_core::Zeroize::zeroize(&mut b);
                k
            }

            #[inline]
            fn scalar_from_slice_public(bytes: &[u8]) -> Option<Fn> {
                let b: &[u8; $bytes] = bytes.try_into().ok()?;
                Fn::from_bytes_public(b)
            }

            fn scalar_reduce_slice(bytes: &[u8]) -> Fn {
                let mut b = [0u8; $bytes];
                let n = core::cmp::min($bytes, bytes.len());
                // The leftmost bytes, which is what `bits2int` takes when the
                // input is at least as wide as the order.
                b[$bytes - n..].copy_from_slice(&bytes[..n]);
                Fn::from_bytes_reduced(&b)
            }
        }

        impl ecdsa::EcdsaCurve for $curve {
            type Digest = $digest;
            type Hmac = $hmac;
        }

        #[doc = $ecdsa_doc]
        pub struct $ecdsa;

        impl Algorithm for $ecdsa {
            const ID: &'static str = $ecdsa_id;
            const NAME: &'static str = $ecdsa_name;
        }

        impl SignatureScheme for $ecdsa {
            const PRIVATE_KEY_LEN: usize = $bytes;
            /// SEC1 uncompressed: `0x04 || X || Y`.
            const PUBLIC_KEY_LEN: usize = 1 + 2 * $bytes;
            /// Fixed-width `r || s`.
            const SIGNATURE_LEN: usize = 2 * $bytes;

            fn public_key(private_key: &[u8], out: &mut [u8]) -> Result<()> {
                ecdsa::public_key::<$curve>(private_key, out)
            }

            fn sign(private_key: &[u8], message: &[u8], signature: &mut [u8]) -> Result<()> {
                ecdsa::sign::<$curve>(private_key, message, signature)
            }

            fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
                ecdsa::verify::<$curve>(public_key, message, signature)
            }
        }

        impl $ecdsa {
            /// Verify a signature over a digest the caller computed, for
            /// signatures made with a hash other than this curve's own.
            ///
            /// `digest` must be one of [`crate::PREHASH_LENS`] and at least as
            /// wide as the group order (up to 64 bytes); narrower is refused
            /// with `InvalidLength`. Which hash produced it is the caller's to
            /// establish: nothing here can tell.
            pub fn verify_prehash(
                public_key: &[u8],
                digest: &[u8],
                signature: &[u8],
            ) -> Result<()> {
                ecdsa::verify_prehash::<$curve>(public_key, digest, signature)
            }

            /// Compute the public key in SEC1 compressed form.
            pub fn public_key_compressed(private_key: &[u8], out: &mut [u8]) -> Result<()> {
                ecdsa::public_key_compressed::<$curve>(private_key, out)
            }

            /// Rewrite a signature to its low-`s` form, if it is not already.
            ///
            /// ECDSA is malleable: `(r, s)` and `(r, n - s)` are both valid
            /// for the same message. Verification here accepts both, as the
            /// standards do; apply this where a signature doubles as an
            /// identifier.
            pub fn normalize_s(signature: &mut [u8]) -> Result<()> {
                ecdsa::normalize_s::<$curve>(signature)
            }

            /// Whether a signature is already in low-`s` form.
            pub fn has_low_s(signature: &[u8]) -> Result<bool> {
                ecdsa::has_low_s::<$curve>(signature)
            }
        }

        impl SelfTest for $ecdsa {
            fn self_test() -> Result<()> {
                // Verification of a published signature, then a signature of
                // our own: signing is deterministic (RFC 6979), so it is made
                // twice and must agree, and must verify.
                let mut pk = [0u8; 1 + 2 * $bytes];
                ic_core::codec::hex_decode($kat_pk, &mut pk)?;
                let mut sig = [0u8; 2 * $bytes];
                ic_core::codec::hex_decode($kat_sig, &mut sig)?;
                <Self as SignatureScheme>::verify(&pk, $kat_msg, &sig)?;

                let key = [0x2au8; $bytes];
                let mut own_pk = [0u8; 1 + 2 * $bytes];
                <Self as SignatureScheme>::public_key(&key, &mut own_pk)?;
                let mut own = [0u8; 2 * $bytes];
                <Self as SignatureScheme>::sign(&key, b"self-test", &mut own)?;
                let mut again = [0u8; 2 * $bytes];
                <Self as SignatureScheme>::sign(&key, b"self-test", &mut again)?;
                ensure!(
                    ic_core::ct::verify(&own, &again),
                    SelfTestFailed,
                    $ecdsa_id
                );
                <Self as SignatureScheme>::verify(&own_pk, b"self-test", &own)?;

                // A flipped bit must be rejected, in either signature.
                sig[0] ^= 1;
                own[0] ^= 1;
                ensure!(
                    <Self as SignatureScheme>::verify(&pk, $kat_msg, &sig).is_err()
                        && <Self as SignatureScheme>::verify(&own_pk, b"self-test", &own).is_err(),
                    SelfTestFailed,
                    $ecdsa_id
                );
                Ok(())
            }
        }

        #[doc = $ecdh_doc]
        pub struct $ecdh;

        impl Algorithm for $ecdh {
            const ID: &'static str = $ecdh_id;
            const NAME: &'static str = $ecdh_name;
        }

        impl KeyAgreement for $ecdh {
            const PRIVATE_KEY_LEN: usize = $bytes;
            /// SEC1 uncompressed: `0x04 || X || Y`.
            const PUBLIC_KEY_LEN: usize = 1 + 2 * $bytes;
            const SHARED_SECRET_LEN: usize = $bytes;

            fn public_key(private_key: &[u8], out: &mut [u8]) -> Result<()> {
                ecdh::public_key::<$curve>(private_key, out)
            }

            fn agree(private_key: &[u8], peer_public_key: &[u8], out: &mut [u8]) -> Result<()> {
                ecdh::agree::<$curve>(private_key, peer_public_key, out)
            }
        }

        impl $ecdh {
            /// Compute the public key in SEC1 compressed form.
            /// [`KeyAgreement::agree`] accepts either form.
            pub fn public_key_compressed(private_key: &[u8], out: &mut [u8]) -> Result<()> {
                ecdh::public_key_compressed::<$curve>(private_key, out)
            }
        }

        impl SelfTest for $ecdh {
            fn self_test() -> Result<()> {
                let mut d = [0u8; $bytes];
                ic_core::codec::hex_decode($kat_d, &mut d)?;
                let mut peer = [0u8; 1 + 2 * $bytes];
                ic_core::codec::hex_decode($kat_peer, &mut peer)?;
                let mut want = [0u8; $bytes];
                ic_core::codec::hex_decode($kat_z, &mut want)?;

                let mut got = [0u8; $bytes];
                <Self as KeyAgreement>::agree(&d, &peer, &mut got)?;
                ensure!(ic_core::ct::verify(&want, &got), SelfTestFailed, $ecdh_id);
                Ok(())
            }
        }

        /// A point in Jacobian coordinates.
        pub type Point = crate::nist::point::Point<$curve>;
        /// A point in affine coordinates.
        pub type AffinePoint = crate::nist::point::AffinePoint<$curve>;
        /// A peer's public key for the curve's ECDH, decoded, validated and
        /// expanded once: `new` takes its SEC1 encoding and refuses what
        /// `agree` would refuse; `agree` takes a private key and writes the
        /// shared secret, doing only the scalar multiplication.
        pub type PreparedPublicKey = crate::nist::ecdh::PreparedPublicKey<$curve>;

        #[cfg(test)]
        mod tests {
            use super::*;
            use crate::nist::gentable::HasGeneratorTable;

            fn hex(s: &str) -> std::vec::Vec<u8> {
                let mut out = std::vec![0u8; s.len() / 2];
                ic_core::codec::hex_decode(s.as_bytes(), &mut out).unwrap();
                out
            }

            fn scalar(v: u64) -> Fn {
                let mut b = [0u8; $bytes];
                b[$bytes - 8..].copy_from_slice(&v.to_be_bytes());
                Fn::from_bytes(&b).unwrap()
            }

            #[test]
            fn modulus_shapes_hold() {
                // p = 3 mod 4 is what `sqrt` relies on.
                assert_eq!(P[0] & 3, 3);
                // ORDER_BITS is the order's bit length, and n is above
                // 2^(ORDER_BITS - 1), which the incomplete additions' bounds
                // rely on: the top bit is set and something below it is too.
                let top = N[$limbs - 1];
                let bits = 64 * ($limbs - 1) + (64 - top.leading_zeros() as usize);
                assert_eq!(bits, $order_bits);
                let power_of_two = N[..$limbs - 1].iter().all(|l| *l == 0) && top.is_power_of_two();
                assert!(!power_of_two);
            }

            #[test]
            fn the_base_point_is_on_the_curve_and_has_order_n() {
                let g = Point::generator();
                let ga = g.to_affine().unwrap();
                assert!(bool::from(ga.is_on_curve()));
                // n * G is the identity and (n - 1) * G is -G.
                let n_minus_1 = Fn::ONE.neg();
                let q = g.mul_scalar(&n_minus_1);
                assert!(bool::from(q.ct_eq(&g.neg())));
                assert!(bool::from(q.add(&g).is_identity()));
                // Through the table as well.
                let q = Point::mul_generator(&n_minus_1);
                assert!(bool::from(q.ct_eq(&g.neg())));
            }

            #[test]
            fn the_published_base_point_is_not_a_different_curve() {
                // x^3 + a x + b at the generator is y^2 -- the check above --
                // and a point with y changed is off the curve.
                let mut ga = Point::generator().to_affine().unwrap();
                ga.y = ga.y.add(&Fp::ONE);
                assert!(!bool::from(ga.is_on_curve()));
            }

            #[test]
            fn doubling_agrees_with_addition_and_small_multiples() {
                let g = Point::generator();
                let two_g = g.double();
                assert!(bool::from(two_g.ct_eq(&g.add(&g))));
                let mut acc = Point::identity();
                for k in 0u64..40 {
                    assert!(bool::from(acc.ct_eq(&g.mul_scalar(&scalar(k)))), "{k}");
                    assert!(bool::from(acc.ct_eq(&Point::mul_generator(&scalar(k)))), "{k}");
                    assert!(bool::from(
                        acc.ct_eq(&g.mul_scalar_vartime(&scalar(k)))
                    ));
                    acc = acc.add(&g);
                }
            }

            #[test]
            fn scalar_multiplication_is_linear() {
                let g = Point::generator();
                let (a, b) = (scalar(0x1234_5678_9abc_def1), scalar(0xfedc_ba98_7654_3211));
                let lhs = g.mul_scalar(&a.add(&b));
                let rhs = g.mul_scalar(&a).add(&g.mul_scalar(&b));
                assert!(bool::from(lhs.ct_eq(&rhs)));
                // a * (b * G) = (a * b) * G
                let lhs = g.mul_scalar(&b).mul_scalar(&a);
                assert!(bool::from(lhs.ct_eq(&g.mul_scalar(&a.mul(&b)))));
            }

            #[test]
            fn sec1_round_trips_and_decoding_rejects_bad_encodings() {
                let g = Point::generator().double().to_affine().unwrap();
                let mut u = [0u8; 1 + 2 * $bytes];
                assert!(g.write_uncompressed(&mut u));
                let mut c = [0u8; 1 + $bytes];
                assert!(g.write_compressed(&mut c));
                for enc in [&u[..], &c[..]] {
                    let back = AffinePoint::from_sec1(enc).unwrap();
                    assert!(bool::from(back.x.ct_eq(&g.x)) && bool::from(back.y.ct_eq(&g.y)));
                }
                // Off the curve, a coordinate at or above p, wrong tags and
                // lengths, the all-zero point, and the empty input.
                let mut bad = u;
                bad[$bytes + 1 + $bytes - 1] ^= 1;
                assert!(AffinePoint::from_sec1(&bad).is_none());
                let mut bad = u;
                bad[1..1 + $bytes].copy_from_slice(&hex(&"ff".repeat($bytes)));
                assert!(AffinePoint::from_sec1(&bad).is_none());
                let mut bad = u;
                bad[0] = 0x05;
                assert!(AffinePoint::from_sec1(&bad).is_none());
                let mut bad = c;
                bad[0] = 0x04;
                assert!(AffinePoint::from_sec1(&bad).is_none());
                assert!(AffinePoint::from_sec1(&u[..u.len() - 1]).is_none());
                assert!(AffinePoint::from_sec1(&[0u8; 1 + 2 * $bytes]).is_none());
                assert!(AffinePoint::from_sec1(&[0x00]).is_none());
                assert!(AffinePoint::from_sec1(&[]).is_none());
            }

            #[test]
            fn compressed_points_with_no_square_root_are_refused() {
                let mut x = Fp::ONE;
                loop {
                    let rhs = <$curve as Curve>::curve_rhs(&x);
                    if <$curve as Curve>::sqrt(&rhs).square() != rhs {
                        break;
                    }
                    x = x.add(&Fp::ONE);
                }
                let mut c = std::vec![0x02u8];
                c.extend_from_slice(x.to_bytes().as_ref());
                assert!(AffinePoint::from_sec1(&c).is_none());
            }

            #[test]
            fn ecdsa_signs_and_verifies_and_rejects_tampering() {
                let key = [0x2au8; $bytes];
                let mut pk = [0u8; 1 + 2 * $bytes];
                $ecdsa::public_key(&key, &mut pk).unwrap();
                let mut sig = [0u8; 2 * $bytes];
                $ecdsa::sign(&key, b"message", &mut sig).unwrap();
                $ecdsa::verify(&pk, b"message", &sig).unwrap();
                assert!($ecdsa::verify(&pk, b"messagE", &sig).is_err());
                for i in [0, $bytes - 1, $bytes, 2 * $bytes - 1] {
                    let mut t = sig;
                    t[i] ^= 0x80;
                    assert!($ecdsa::verify(&pk, b"message", &t).is_err(), "{i}");
                }
                // r = 0, s = 0, r = n, s = n.
                let mut z = sig;
                z[..$bytes].fill(0);
                assert!($ecdsa::verify(&pk, b"message", &z).is_err());
                let mut z = sig;
                z[$bytes..].fill(0);
                assert!($ecdsa::verify(&pk, b"message", &z).is_err());
                let mut n_bytes = [0u8; $bytes];
                crate::nist::arith::to_be_bytes(&N, &mut n_bytes);
                let mut z = sig;
                z[..$bytes].copy_from_slice(&n_bytes);
                assert!($ecdsa::verify(&pk, b"message", &z).is_err());
                let mut z = sig;
                z[$bytes..].copy_from_slice(&n_bytes);
                assert!($ecdsa::verify(&pk, b"message", &z).is_err());
                // Deterministic, and the other s verifies and normalises.
                let mut again = [0u8; 2 * $bytes];
                $ecdsa::sign(&key, b"message", &mut again).unwrap();
                assert_eq!(sig, again);
                let mut other = sig;
                $ecdsa::normalize_s(&mut other).unwrap();
                assert!($ecdsa::has_low_s(&other).unwrap());
                $ecdsa::verify(&pk, b"message", &other).unwrap();
                // Compressed key, same point.
                let mut cpk = [0u8; 1 + $bytes];
                $ecdsa::public_key_compressed(&key, &mut cpk).unwrap();
                $ecdsa::verify(&cpk, b"message", &sig).unwrap();
            }

            #[test]
            fn ecdsa_refuses_bad_private_keys() {
                let mut sig = [0u8; 2 * $bytes];
                assert!($ecdsa::sign(&[0u8; $bytes], b"m", &mut sig).is_err());
                let mut n_bytes = [0u8; $bytes];
                crate::nist::arith::to_be_bytes(&N, &mut n_bytes);
                assert!($ecdsa::sign(&n_bytes, b"m", &mut sig).is_err());
                assert!($ecdsa::sign(&[1u8; $bytes - 1], b"m", &mut sig).is_err());
                let mut pk = [0u8; 1 + 2 * $bytes];
                assert!($ecdsa::public_key(&[0u8; $bytes], &mut pk).is_err());
            }

            #[test]
            fn ecdh_agrees_and_refuses_bad_inputs() {
                let (a, b) = ([0x11u8; $bytes], [0x22u8; $bytes]);
                let (mut apk, mut bpk) = ([0u8; 1 + 2 * $bytes], [0u8; 1 + 2 * $bytes]);
                $ecdh::public_key(&a, &mut apk).unwrap();
                $ecdh::public_key(&b, &mut bpk).unwrap();
                let (mut z1, mut z2) = ([0u8; $bytes], [0u8; $bytes]);
                $ecdh::agree(&a, &bpk, &mut z1).unwrap();
                $ecdh::agree(&b, &apk, &mut z2).unwrap();
                assert_eq!(z1, z2);
                // A compressed peer gives the same secret, and so does a
                // prepared one.
                let mut bc = [0u8; 1 + $bytes];
                $ecdh::public_key_compressed(&b, &mut bc).unwrap();
                let mut z3 = [0u8; $bytes];
                $ecdh::agree(&a, &bc, &mut z3).unwrap();
                assert_eq!(z1, z3);
                let mut z4 = [0u8; $bytes];
                PreparedPublicKey::new(&bpk).unwrap().agree(&a, &mut z4).unwrap();
                assert_eq!(z1, z4);

                let mut out = [0u8; $bytes];
                assert!($ecdh::agree(&[0u8; $bytes], &bpk, &mut out).is_err());
                let mut n_bytes = [0u8; $bytes];
                crate::nist::arith::to_be_bytes(&N, &mut n_bytes);
                assert!($ecdh::agree(&n_bytes, &bpk, &mut out).is_err());
                let mut off = bpk;
                off[2 * $bytes] ^= 1;
                assert!($ecdh::agree(&a, &off, &mut out).is_err());
                assert!(PreparedPublicKey::new(&off).is_err());
                assert!($ecdh::agree(&a, &bpk[..bpk.len() - 1], &mut out).is_err());
                assert!($ecdh::agree(&a, &bpk, &mut [0u8; $bytes - 1]).is_err());
            }

            #[test]
            fn self_tests_pass() {
                $ecdsa::self_test().unwrap();
                $ecdh::self_test().unwrap();
            }

            #[test]
            fn the_table_agrees_with_the_generic_multiplication() {
                for k in [1u64, 2, 3, 15, 16, 17, 255, 256, 0xffff_ffff_ffff_ffff] {
                    let s = scalar(k);
                    let g = Point::generator();
                    let want = g.mul_scalar(&s);
                    assert!(bool::from(<$curve as HasGeneratorTable>::mul_generator(&s).ct_eq(&want)));
                    assert!(bool::from(
                        <$curve as HasGeneratorTable>::mul_generator_vartime(&s).ct_eq(&want)
                    ));
                }
            }
        }
    };
}

pub(crate) use weierstrass_curve;
