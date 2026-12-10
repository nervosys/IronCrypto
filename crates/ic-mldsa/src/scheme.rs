//! The ML-DSA scheme, once, for every parameter set.
//!
//! FIPS 204's three parameter sets differ only in their numbers: the matrix
//! shape `k` by `l`, the secret bound `eta`, the challenge weight `tau`, the
//! mask bound `gamma1`, the rounding range `gamma2`, the hint budget `omega`,
//! and the challenge digest length. So the scheme is written here once, as a
//! macro over those, and each set is one invocation: [`crate::sign`] for
//! ML-DSA-65, [`crate::sign44`] and [`crate::sign87`] for the others. What
//! does not depend on the set -- the hash, the message framing, the pre-hash
//! choice -- is written once below, so every set shares one [`PreHash`].
//!
//! A macro rather than generics for the same reason as ML-KEM's: each set
//! wants fixed-size key and signature arrays, and their lengths are
//! arithmetic on the parameters, which stable Rust cannot express over a
//! generic parameter.
//!
//! ML-DSA-65 was written first and on its own; this is that code with its
//! constants lifted out, not a rewrite. Each set is checked against its own
//! NIST ACVP vectors.

use ic_core::traits::internal::Xof;
use ic_hash::Shake256;

/// How many times signing will retry before giving up.
///
/// Rejection is expected — the parameters aim for a handful of iterations — so
/// a cap this high is only ever reached by a bug or by a caller feeding a
/// broken key. Looping forever would turn that into a hang instead of an error.
pub(crate) const MAX_ATTEMPTS: usize = 1000;

/// Bytes of stack below a signature's frame that it scrubs on return, in
/// hosted builds only. The method is `ic_core::stack_scrub`. Measured in
/// release on x86-64 with AVX-512VL: ML-DSA-65 keygen reaches 27327 bytes and
/// sign 30927; ML-DSA-87 keygen 32543 and sign 37455 (the deepest). 65536 is
/// the next power of two above that, shared by the three parameter sets. The
/// basis is in docs/CONSTANT_TIME.md.
///
/// What signing and key generation hold across their work with `std` is on
/// the heap and wiped on drop (see "What signing holds"), not on the stack:
/// holding it on the stack had taken ML-DSA-87 keygen to 58711 bytes in the
/// benchmark build and 67007 in a test build, past this depth. With this set
/// to 0, the deepest byte written below the call is now, for ML-DSA-87,
/// 19575 (sign) and 31735 (keygen, which signs) in `bench/src/stack.rs`'s
/// build, and 18239 and 40063 in a release test build. The depth reached
/// varies by build by several kilobytes, which is why the margin is wide.
/// The `_streamed` entry points, which hold nothing on the heap, reach
/// 26863 (sign) and 34543 (keygen) for ML-DSA-87 in the benchmark build
/// (2026-12-06), and are scrubbed by the same calls.
#[cfg(feature = "std")]
pub(crate) const STACK_SCRUB: usize = 65536;

/// Scrubs `BYTES` of stack below the caller when dropped, for constructors
/// that return a key by value and cannot run `ic_core::stack_scrub` after
/// writing the return slot in any other way.
#[cfg(feature = "std")]
pub(crate) struct ScrubOnDrop<const BYTES: usize>;

#[cfg(feature = "std")]
impl<const BYTES: usize> Drop for ScrubOnDrop<BYTES> {
    fn drop(&mut self) {
        ic_core::stack_scrub::<BYTES>();
    }
}

/// `H`: SHAKE-256 over the concatenation of `parts`.
pub(crate) fn h(parts: &[&[u8]], out: &mut [u8]) {
    let mut x = Shake256::default();
    for part in parts {
        <Shake256 as Xof>::update(&mut x, part);
    }
    x.finalize_xof_in_place(out);
}

/// `M'` for the pure variant: a domain byte, the context length, the context,
/// then the message.
///
/// The two leading bytes are what keep a pure signature from colliding with a
/// pre-hashed one over the same message, so they are not optional framing.
pub(crate) fn message_prefix(domain: u8, ctx: &[u8]) -> ([u8; 2], bool) {
    ([domain, ctx.len() as u8], ctx.len() <= 255)
}

/// The pieces of `M'`, assembled without allocating.
///
/// `mu` is hashed over `tr`, the two framing bytes, the context and then
/// whatever the variant contributes. There is no `Vec` here, so the parts are
/// gathered into a fixed array; four is the most any variant needs, and the
/// assertion says so rather than silently truncating a fifth.
pub(crate) struct Framed<'a> {
    parts: [&'a [u8]; 5],
    len: usize,
}

impl<'a> Framed<'a> {
    pub(crate) fn new(tr: &'a [u8], prefix: &'a [u8], ctx: &'a [u8], rest: &[&'a [u8]]) -> Self {
        assert!(rest.len() <= 2, "M' has at most two trailing parts");
        let mut parts: [&[u8]; 5] = [&[]; 5];
        parts[0] = tr;
        parts[1] = prefix;
        parts[2] = ctx;
        for (slot, part) in parts[3..].iter_mut().zip(rest.iter()) {
            *slot = part;
        }
        Framed {
            parts,
            len: 3 + rest.len(),
        }
    }

    pub(crate) fn as_slice(&self) -> &[&'a [u8]] {
        &self.parts[..self.len]
    }
}

/// The domain byte for the pure variant, which signs the message itself.
pub(crate) const DOMAIN_PURE: u8 = 0;

/// The domain byte for the pre-hash variant.
pub(crate) const DOMAIN_PREHASH: u8 = 1;

/// Approved pre-hash functions for HashML-DSA.
///
/// The digest alone is not what gets signed: FIPS 204 places the DER encoding
/// of the hash function's object identifier in front of it. That is what binds
/// a signature to *which* hash produced the digest, and without it a signature
/// over SHA-256(m) would also verify as one over a SHA-512 digest that happened
/// to collide with it in its first 32 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreHash {
    /// SHA-256, OID 2.16.840.1.101.3.4.2.1.
    Sha256,
    /// SHA-384, OID 2.16.840.1.101.3.4.2.2.
    Sha384,
    /// SHA-512, OID 2.16.840.1.101.3.4.2.3.
    Sha512,
}

/// The longest digest any [`PreHash`] produces.
pub(crate) const MAX_DIGEST: usize = 64;

impl PreHash {
    /// The DER encoding of the hash function's object identifier.
    ///
    /// Tag and length included, which is what FIPS 204 concatenates. The
    /// trailing byte is the only difference between the three, and the tests
    /// rebuild these from the OID arcs rather than trusting the transcription.
    pub const fn oid_der(self) -> &'static [u8] {
        match self {
            Self::Sha256 => &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
            ],
            Self::Sha384 => &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
            ],
            Self::Sha512 => &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
            ],
        }
    }

    /// Digest length in bytes.
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// Hash `message`, returning the digest and its length.
    pub(crate) fn digest(self, message: &[u8]) -> ([u8; MAX_DIGEST], usize) {
        use ic_core::traits::internal::Digest;
        let mut out = [0u8; MAX_DIGEST];
        match self {
            Self::Sha256 => out[..32].copy_from_slice(ic_hash::Sha256::digest(message).as_ref()),
            Self::Sha384 => out[..48].copy_from_slice(ic_hash::Sha384::digest(message).as_ref()),
            Self::Sha512 => out[..64].copy_from_slice(ic_hash::Sha512::digest(message).as_ref()),
        }
        (out, self.digest_len())
    }
}

/// Held for each whole ML-DSA key generation and signature: Intel's MCDT
/// mitigation (`ic_core::mcdt`) and a vector-register clear when it drops
/// (`ic_core::vregs`), on every way out.
///
/// The default x86-64 build compiles no instruction on Intel's MCDT list
/// into ML-DSA. A build for `x86-64-v3` or later (`-C target-cpu=native` on
/// a recent CPU) does: the compiler vectorises the NTT's and the pointwise
/// product's 32-by-32-bit multiplications into `vpmuldq` and `vpmuludq`
/// (`vpmullq` on AVX-512), on `s1`, `s2`, `t0` and `y` in signing and on
/// `s1` in key generation (docs/CONSTANT_TIME.md, "MXCSR configuration
/// dependent timing"). Once per operation, tens of cycles against a key
/// generation's or a signature's tens of microseconds.
///
/// The tuple drops in order, so the mitigation ends before the clear.
#[inline(always)]
pub(crate) fn mcdt_and_wipe() -> (ic_core::mcdt::Guard, ic_core::vregs::Wipe) {
    let wipe = ic_core::vregs::Wipe::new();
    (ic_core::mcdt::Guard::enter(), wipe)
}

/// Instantiate ML-DSA for one parameter set, in the module that invokes it.
macro_rules! ml_dsa {
    ($k:literal, $l:literal, $eta:literal, $eta_bits:ident, $tau:literal, $gamma1:expr, $gamma2:ident, $omega:literal, $c_tilde:literal) => {
        use $crate::encode::{
            bit_pack, bit_unpack, hint_pack_bits, hint_unpack_bits,
            packed_len, simple_bit_pack, simple_bit_unpack, w1_bits, z_bits, HintRow, T0_BITS,
            T1_BITS,
        };
        #[cfg(test)]
        use $crate::encode::{hint_bools, hint_pack, hint_unpack};
        use $crate::poly::{Poly, N};
        use $crate::rounding::{
            form_z, hint_bits, low_check, normalize_high, power2round_normalized_poly, reduce_sum,
            use_hint, Flags, D,
        };
        #[cfg(test)]
        use $crate::rounding::{decompose_poly, make_hint_poly, use_hint_poly};
        #[cfg(any(test, feature = "std"))]
        use $crate::lanes::Task;
        use $crate::sample::{expand_mask_poly, rej_bounded_poly, rej_ntt_poly, sample_in_ball};
        use $crate::scheme::{h, message_prefix, Framed, DOMAIN_PREHASH, DOMAIN_PURE, MAX_ATTEMPTS};
        pub use $crate::scheme::PreHash;
        use ic_core::Zeroize;

        /// Bits per packed secret coefficient, for this set's `eta`.
        const ETA_BITS: u32 = $crate::encode::$eta_bits;
        /// Low-order rounding range, for this set.
        const GAMMA2: i32 = $crate::rounding::$gamma2;

        /// Rows of `A`, and the length of `t`, `s2` and `w`.
        pub const K: usize = $k;
        /// Columns of `A`, and the length of `s1`, `y` and `z`.
        pub const L: usize = $l;
        /// Secret coefficient bound.
        pub const ETA: i32 = $eta;
        /// Nonzero coefficients in the challenge.
        pub const TAU: usize = $tau;
        /// `tau * eta`, the bound on `c*s`.
        pub const BETA: i32 = (TAU as i32) * ETA;
        /// Mask bound.
        pub const GAMMA1: i32 = $gamma1;
        /// Maximum total hint weight.
        pub const OMEGA: usize = $omega;
        /// Bytes of challenge digest, `lambda / 4`.
        pub const C_TILDE_LEN: usize = $c_tilde;

        /// Bytes in a seed.
        pub const SEED_LEN: usize = 32;

        const T1_LEN: usize = packed_len(T1_BITS);
        const T0_LEN: usize = packed_len(T0_BITS);
        const S_LEN: usize = packed_len(ETA_BITS);
        const Z_LEN: usize = packed_len(z_bits(GAMMA1));
        const W1_LEN: usize = packed_len(w1_bits(GAMMA2));

        /// Encoded verification key length.
        pub const PUBLIC_KEY_LEN: usize = SEED_LEN + K * T1_LEN;
        /// Encoded signing key length.
        pub const SECRET_KEY_LEN: usize = SEED_LEN + SEED_LEN + 64 + L * S_LEN + K * S_LEN + K * T0_LEN;
        /// Encoded signature length.
        pub const SIGNATURE_LEN: usize = C_TILDE_LEN + L * Z_LEN + OMEGA + K;
        /// Length of the message representative `mu` that [`sign_mu`] and
        /// [`verify_mu`] take, in bytes (FIPS 204 Algorithm 7 line 6).
        pub const MU_LEN: usize = 64;

        /// Where `s1`, `s2` and `t0` start in an encoded signing key.
        const SK_S1_AT: usize = 128;
        const SK_S2_AT: usize = SK_S1_AT + L * S_LEN;
        const SK_T0_AT: usize = SK_S2_AT + K * S_LEN;
        const _: () = { assert!(SK_T0_AT + K * T0_LEN == SECRET_KEY_LEN) };

        // # Where `A` is held
        //
        // `A` is `k * l` polynomials of a kilobyte each: 56 KiB for ML-DSA-87,
        // and with the vectors around it signing once peaked at 243 KiB of
        // stack, more RAM than most Cortex-M parts have. Each entry of `A` is a
        // pure function of `rho` and its two indices, so sampling it where it
        // is used gives the same values as sampling the whole matrix first, and
        // the ACVP vectors confirm the outputs are unchanged. `rho` is public,
        // so where and how often an entry is sampled changes nothing the timing
        // depends on.
        //
        // With `std`, `A` is sampled whole, four or eight entries at a time
        // where the CPU has a vector Keccak (`crate::lanes`), and held on the
        // heap, which costs no stack: in [`HeldMatrix`] for key generation and
        // verification, and in signing's [`SignHeap`]. Signing uses all of `A`
        // on every attempt, and an attempt usually fails, so sampling per use
        // would multiply the sampling by the attempt count. Without `std`,
        // [`StreamedMatrix`] samples each entry where it is used and holds
        // nothing, as before: key generation and verification use each entry
        // once and lose nothing by it, and signing pays the sampling again on
        // each attempt. `bench/src/stack.rs` measures both stack use and time.
        //
        // The `_streamed` entry points ([`sign_streamed`], [`verify_streamed`],
        // [`keygen_streamed`] and the rest) take the path a build without
        // `std` takes, in every build, so a caller that must not allocate can
        // have it without giving up `std` for the whole build: a cargo feature
        // would be unified across the build and move every other caller onto
        // the slower path too. Each private function below that differs takes
        // a `const STREAMED: bool`; `false` is the build's default (held with
        // `std`, streamed without) and `true` streams in either build. The
        // two give the same bytes: the ACVP vectors run through both, and
        // `tests/no_alloc.rs` counts the allocations.

        /// `A[r][s]`, generated on demand, in the index order FIPS 204 specifies.
        ///
        /// It comes from `rho || s || r`, column byte first. See
        /// [`crate::sample::rej_ntt_poly`] for why this is called out rather than
        /// assumed.
        fn a_entry(rho: &[u8; 32], r: usize, s: usize) -> Poly {
            rej_ntt_poly(rho, s as u8, r as u8)
        }

        /// `c * v`, with both `c` and `v` already in the transform domain.
        ///
        /// Taking `v` pre-transformed is not a micro-optimisation. The signing loop
        /// multiplies by `s1`, `s2` and `t0` on every attempt, and they never change,
        /// so transforming inside would redo the same work on every rejection — and,
        /// worse, would make it easy to pass a plain-domain polynomial by mistake and
        /// get a result that is wrong by a Montgomery factor rather than obviously
        /// broken.
        fn scale(c_hat: &Poly, v_hat: &Poly) -> Poly {
            let mut product = c_hat.pointwise(v_hat);
            product.inv_ntt();
            product
        }

        /// `ExpandA` in full: the reference the on-demand entries are tested against.
        #[cfg(test)]
        fn expand_a(rho: &[u8; 32]) -> [[Poly; L]; K] {
            let mut a = [[Poly::ZERO; L]; K];
            for (r, row) in a.iter_mut().enumerate() {
                for (s, cell) in row.iter_mut().enumerate() {
                    *cell = rej_ntt_poly(rho, s as u8, r as u8);
                }
            }
            a
        }

        /// `A * v` over a held matrix: the reference for
        /// [`MatrixSource::row_times`].
        #[cfg(test)]
        fn matrix_apply(a: &[[Poly; L]; K], v_hat: &[Poly; L]) -> [Poly; K] {
            let mut out = [Poly::ZERO; K];
            for (row, dest) in a.iter().zip(out.iter_mut()) {
                let mut acc = Poly::ZERO;
                for (cell, v) in row.iter().zip(v_hat.iter()) {
                    acc = acc.add(&cell.pointwise(v));
                }
                // Reduced first, as the live code and FIPS 204's reference do: the
                // inverse transform's input bound is q - 1 in magnitude.
                acc.reduce();
                acc.inv_ntt();
                *dest = acc;
            }
            out
        }

        #[cfg(test)]
        fn ntt_vec<const M: usize>(v: &[Poly; M]) -> [Poly; M] {
            let mut out = *v;
            for p in out.iter_mut() {
                p.ntt();
            }
            out
        }

        #[cfg(test)]
        mod external_mu {
            use super::*;

            /// `mu` and `sign_mu` together are `sign`, byte for byte, and
            /// `verify_mu` agrees with `verify`. The ACVP and Wycheproof
            /// external-mu vectors check the values; this checks the
            /// equivalence the split depends on, for this parameter set.
            #[test]
            fn mu_then_sign_mu_is_sign() {
                let (mut pk, mut sk) = ([0u8; PUBLIC_KEY_LEN], [0u8; SECRET_KEY_LEN]);
                assert!(keygen(&[0x6d; 32], &mut pk, &mut sk));
                let mut m = [0u8; MU_LEN];
                assert!(mu(&pk, b"message", b"ctx", &mut m));
                for rnd in [[0u8; 32], [0x5a; 32]] {
                    let (mut whole, mut split) = ([0u8; SIGNATURE_LEN], [0u8; SIGNATURE_LEN]);
                    assert!(sign(&sk, b"message", b"ctx", &rnd, &mut whole));
                    assert!(sign_mu(&sk, &m, &rnd, &mut split));
                    assert_eq!(whole, split);
                    assert!(verify_mu(&pk, &m, &split));
                    assert!(verify(&pk, b"message", b"ctx", &split));
                }
                let mut other = m;
                other[63] ^= 1;
                let mut sig = [0u8; SIGNATURE_LEN];
                assert!(sign_mu(&sk, &m, &[0u8; 32], &mut sig));
                assert!(!verify_mu(&pk, &other, &sig), "mu is bound");
                // The context limit holds for mu as for sign.
                assert!(!mu(&pk, b"message", &[0u8; 256], &mut m));
            }
        }

        #[cfg(test)]
        mod key_range {
            use super::*;

            /// A semi-expanded key whose `s1` or `s2` holds an encoding above
            /// `2 * eta` is refused by every signer, and one at `2 * eta`
            /// (the coefficient `-eta`, in range) is not.
            ///
            /// Wycheproof's `InvalidPrivateKey` cases check the refusal with
            /// real keys; this checks the boundary, which they do not pin, at
            /// the first coefficient of `s1` and of `s2` and at the last of
            /// `s2`, so that a scan that stopped short of the end would fail.
            #[test]
            fn out_of_range_secrets_are_refused_at_the_boundary() {
                let (mut pk, mut sk) = ([0u8; PUBLIC_KEY_LEN], [0u8; SECRET_KEY_LEN]);
                assert!(keygen(&[0x2b; 32], &mut pk, &mut sk));
                let mask = ((1u16 << ETA_BITS) - 1) as u8;
                let m = [0u8; MU_LEN];
                // The last coefficient is the top ETA_BITS of the last byte.
                let last = (SK_T0_AT - 1, 8 - ETA_BITS);
                for (at, shift) in [(SK_S1_AT, 0), (SK_S2_AT, 0), last] {
                    for (raw, accepted) in [(2 * ETA, true), (2 * ETA + 1, false)] {
                        let mut bad = sk;
                        bad[at] = (bad[at] & !(mask << shift)) | ((raw as u8) << shift);
                        let mut sig = [0u8; SIGNATURE_LEN];
                        assert_eq!(
                            sign(&bad, b"message", b"", &[0u8; 32], &mut sig),
                            accepted,
                            "sign, byte {at}, encoding {raw}"
                        );
                        assert_eq!(
                            sign_mu(&bad, &m, &[0u8; 32], &mut sig),
                            accepted,
                            "sign_mu, byte {at}, encoding {raw}"
                        );
                    }
                }
            }
        }

        #[cfg(test)]
        mod prepared_signing {
            use super::*;
            use ic_core::ErrorKind;

            /// `PreparedSigningKey::new` and `new_streamed` match every
            /// unprepared signing entry point byte for byte across keys,
            /// messages, contexts (up to the 255-byte ceiling), hedging values,
            /// pre-hash choices, and external-mu inputs.
            #[test]
            fn prepared_signing_matches_unprepared_byte_for_byte() {
                let mut checked = 0usize;
                for key_seed in 0..4u8 {
                    let xi = [key_seed.wrapping_mul(37) ^ 0x51; 32];
                    let (mut pk, mut sk) = ([0u8; PUBLIC_KEY_LEN], [0u8; SECRET_KEY_LEN]);
                    assert!(keygen(&xi, &mut pk, &mut sk));

                    let held = PreparedSigningKey::new(&sk).unwrap();
                    let streamed = PreparedSigningKey::new_streamed(&sk).unwrap();
                    let pvk = PreparedVerifyingKey::new(&pk).unwrap();

                    assert_eq!(held.tr(), &sk[64..128], "held tr");
                    assert_eq!(streamed.tr(), &sk[64..128], "streamed tr");
                    assert_eq!(held.tr(), pvk.tr(), "tr matches PreparedVerifyingKey");

                    // Redacted Debug: must name the type and reveal no secret bytes.
                    let dbg = std::format!("{held:?}");
                    assert!(dbg.contains("PreparedSigningKey"), "Debug: {dbg}");
                    let mut k_hex_buf = [0u8; 16];
                    ic_core::codec::hex_encode(&sk[32..40], &mut k_hex_buf).unwrap();
                    let k_hex = core::str::from_utf8(&k_hex_buf).unwrap();
                    assert!(!dbg.contains(&k_hex), "Debug leaked key material: {dbg}");
                    assert!(!dbg.contains("s1_hat"), "Debug mentioned s1_hat: {dbg}");

                    let long_ctx = [0x55u8; 255];
                    for (mi, (msg, ctx)) in [
                        (&b""[..], &b""[..]),
                        (&b"hello prepared signing"[..], &b"ctx"[..]),
                        (&[0xa3u8; 513][..], &long_ctx[..]),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        let rnd = [((mi as u8).wrapping_mul(19)) ^ key_seed ^ 0x9c; 32];
                        let mut want = [0u8; SIGNATURE_LEN];
                        let mut got_h = [0u8; SIGNATURE_LEN];
                        let mut got_s = [0u8; SIGNATURE_LEN];

                        // Hedged sign.
                        assert!(sign(&sk, msg, ctx, &rnd, &mut want));
                        held.sign(msg, ctx, &rnd, &mut got_h).unwrap();
                        streamed.sign(msg, ctx, &rnd, &mut got_s).unwrap();
                        assert_eq!(got_h, want, "sign held, key {key_seed}, msg {mi}");
                        assert_eq!(got_s, want, "sign streamed, key {key_seed}, msg {mi}");
                        assert!(pvk.verify(msg, ctx, &got_h));

                        // Deterministic sign.
                        assert!(sign_deterministic(&sk, msg, ctx, &mut want));
                        held.sign_deterministic(msg, ctx, &mut got_h).unwrap();
                        streamed.sign_deterministic(msg, ctx, &mut got_s).unwrap();
                        assert_eq!(got_h, want, "det held, key {key_seed}, msg {mi}");
                        assert_eq!(got_s, want, "det streamed, key {key_seed}, msg {mi}");
                        assert!(pvk.verify(msg, ctx, &got_h));

                        // Pre-hash (all three hashes).
                        for ph in [PreHash::Sha256, PreHash::Sha384, PreHash::Sha512] {
                            assert!(sign_prehash(&sk, msg, ctx, ph, &rnd, &mut want));
                            held.sign_prehash(msg, ctx, ph, &rnd, &mut got_h).unwrap();
                            streamed.sign_prehash(msg, ctx, ph, &rnd, &mut got_s).unwrap();
                            assert_eq!(got_h, want, "prehash {ph:?} held");
                            assert_eq!(got_s, want, "prehash {ph:?} streamed");
                            assert!(pvk.verify_prehash(msg, ctx, ph, &got_h));
                        }

                        // External mu.
                        let mut m = [0u8; MU_LEN];
                        assert!(pvk.mu(msg, ctx, &mut m));
                        assert!(sign_mu(&sk, &m, &rnd, &mut want));
                        held.sign_mu(&m, &rnd, &mut got_h).unwrap();
                        streamed.sign_mu(&m, &rnd, &mut got_s).unwrap();
                        assert_eq!(got_h, want, "sign_mu held");
                        assert_eq!(got_s, want, "sign_mu streamed");
                        assert!(pvk.verify_mu(&m, &got_h));

                        checked += 1;
                    }
                }
                assert_eq!(checked, 12, "the comparison did not run");
            }

            /// Hostile and malformed inputs to `PreparedSigningKey`: wrong key
            /// lengths, out-of-range `s1`/`s2` coefficients at the exact
            /// boundary, oversized context, and wrong output buffer lengths.
            #[test]
            fn prepared_signing_refuses_invalid_inputs() {
                let (mut pk, mut sk) = ([0u8; PUBLIC_KEY_LEN], [0u8; SECRET_KEY_LEN]);
                assert!(keygen(&[0x73; 32], &mut pk, &mut sk));

                // Wrong secret key lengths.
                let long_sk = std::vec![0u8; SECRET_KEY_LEN + 1];
                for bad_sk in [&[][..], &sk[..SECRET_KEY_LEN - 1], &long_sk[..]] {
                    assert_eq!(
                        PreparedSigningKey::new(bad_sk).unwrap_err().kind(),
                        ErrorKind::InvalidLength,
                        "new len {}",
                        bad_sk.len()
                    );
                    assert_eq!(
                        PreparedSigningKey::new_streamed(bad_sk).unwrap_err().kind(),
                        ErrorKind::InvalidLength,
                        "new_streamed len {}",
                        bad_sk.len()
                    );
                }

                // Secret coefficient range boundary on `s1` and `s2`.
                let mask = ((1u16 << ETA_BITS) - 1) as u8;
                let last = (SK_T0_AT - 1, 8 - ETA_BITS);
                for (at, shift) in [(SK_S1_AT, 0), (SK_S2_AT, 0), last] {
                    let mut ok_sk = sk;
                    ok_sk[at] = (ok_sk[at] & !(mask << shift)) | (((2 * ETA) as u8) << shift);
                    assert!(
                        PreparedSigningKey::new(&ok_sk).is_ok(),
                        "new at {at} boundary 2*ETA"
                    );
                    assert!(
                        PreparedSigningKey::new_streamed(&ok_sk).is_ok(),
                        "new_streamed at {at} boundary 2*ETA"
                    );

                    let mut bad_sk = sk;
                    bad_sk[at] = (bad_sk[at] & !(mask << shift)) | (((2 * ETA + 1) as u8) << shift);
                    assert_eq!(
                        PreparedSigningKey::new(&bad_sk).unwrap_err().kind(),
                        ErrorKind::MalformedEncoding,
                        "new at {at} boundary 2*ETA+1"
                    );
                    assert_eq!(
                        PreparedSigningKey::new_streamed(&bad_sk).unwrap_err().kind(),
                        ErrorKind::MalformedEncoding,
                        "new_streamed at {at} boundary 2*ETA+1"
                    );
                }

                let held = PreparedSigningKey::new(&sk).unwrap();
                let streamed = PreparedSigningKey::new_streamed(&sk).unwrap();
                let m = [0x11u8; MU_LEN];
                let rnd = [0x22u8; 32];

                for psk in [&held, &streamed] {
                    // Oversized context (256 bytes).
                    let mut sig = [0u8; SIGNATURE_LEN];
                    let overlong = [0u8; 256];
                    assert_eq!(
                        psk.sign(b"m", &overlong, &rnd, &mut sig).unwrap_err().kind(),
                        ErrorKind::InvalidParameter
                    );
                    assert_eq!(
                        psk.sign_deterministic(b"m", &overlong, &mut sig)
                            .unwrap_err()
                            .kind(),
                        ErrorKind::InvalidParameter
                    );
                    assert_eq!(
                        psk.sign_prehash(b"m", &overlong, PreHash::Sha256, &rnd, &mut sig)
                            .unwrap_err()
                            .kind(),
                        ErrorKind::InvalidParameter
                    );

                    // Wrong output buffer lengths.
                    for bad_len in [0usize, SIGNATURE_LEN - 1, SIGNATURE_LEN + 1] {
                        let mut bad_sig = std::vec![0u8; bad_len];
                        assert_eq!(
                            psk.sign(b"m", b"", &rnd, &mut bad_sig).unwrap_err().kind(),
                            ErrorKind::InvalidLength
                        );
                        assert_eq!(
                            psk.sign_deterministic(b"m", b"", &mut bad_sig)
                                .unwrap_err()
                                .kind(),
                            ErrorKind::InvalidLength
                        );
                        assert_eq!(
                            psk.sign_prehash(b"m", b"", PreHash::Sha256, &rnd, &mut bad_sig)
                                .unwrap_err()
                                .kind(),
                            ErrorKind::InvalidLength
                        );
                        assert_eq!(
                            psk.sign_mu(&m, &rnd, &mut bad_sig).unwrap_err().kind(),
                            ErrorKind::InvalidLength
                        );
                    }
                }
            }

            /// `PreparedSigningKey::wipe` clears every secret field while
            /// leaving the public matrix `a` intact.
            #[test]
            fn prepared_signing_wipe_clears_all_secret_fields() {
                let (mut pk, mut sk) = ([0u8; PUBLIC_KEY_LEN], [0u8; SECRET_KEY_LEN]);
                assert!(keygen(&[0x4b; 32], &mut pk, &mut sk));
                let mut psk = PreparedSigningKey::new(&sk).unwrap();
                assert!(psk.key.iter().any(|&b| b != 0));
                assert!(psk.tr.iter().any(|&b| b != 0));
                assert!(psk.s1_hat.iter().all(|p| *p != Poly::ZERO));
                assert!(psk.s2_hat.iter().all(|p| *p != Poly::ZERO));
                assert!(psk.t0_hat.iter().all(|p| *p != Poly::ZERO));

                psk.wipe();

                assert_eq!(psk.key, [0u8; 32], "key survived wipe");
                assert_eq!(psk.tr, [0u8; 64], "tr survived wipe");
                assert!(psk.s1_hat.iter().all(|p| *p == Poly::ZERO), "s1_hat survived wipe");
                assert!(psk.s2_hat.iter().all(|p| *p == Poly::ZERO), "s2_hat survived wipe");
                assert!(psk.t0_hat.iter().all(|p| *p == Poly::ZERO), "t0_hat survived wipe");
            }
        }

        #[cfg(test)]
        mod streaming {
            use super::*;

            /// ExpandS and ExpandMask give the single-stream samplers' bytes in
            /// the order FIPS 204 numbers them, through whichever path this CPU
            /// takes (`crate::lanes` tests the scheduler itself; this tests the
            /// nonces and slots each caller hands it). On a CPU without a vector
            /// Keccak both sides are the single-stream samplers.
            #[test]
            fn the_parallel_expansions_number_their_streams_as_fips_204_does() {
                let mut checked = 0;
                for seed_byte in 0..3u8 {
                    let rho_prime: [u8; 64] = core::array::from_fn(|i| (i as u8).wrapping_mul(13) ^ seed_byte);
                    let mut s = [Poly::ZERO; L + K];
                    expand_s(&rho_prime, &mut s);
                    for (i, p) in s.iter().enumerate() {
                        assert_eq!(*p, rej_bounded_poly(&rho_prime, i as u16, ETA), "ExpandS {i}");
                        checked += 1;
                    }
                    for kappa in [0u16, L as u16, 3 * L as u16, u16::MAX - L as u16] {
                        let mut y = [Poly::ZERO; L];
                        expand_mask(&rho_prime, kappa, &mut y);
                        for (j, p) in y.iter().enumerate() {
                            assert_eq!(*p, expand_mask_poly(&rho_prime, kappa + j as u16, GAMMA1), "ExpandMask {kappa} {j}");
                            checked += 1;
                        }
                    }
                }
                assert_eq!(checked, 3 * (L + K + 4 * L), "the comparison did not run");
            }

            /// Every row generated on demand equals that row of the held product.
            ///
            /// The ACVP vectors already pin the scheme's output; this says where a
            /// break is when one appears, and checks the on-demand path for every
            /// parameter set against the held-matrix form signing used to compute.
            #[test]
            fn on_demand_rows_match_the_held_matrix() {
                let rho: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(29) ^ 0x5c);
                let mut v = [Poly::ZERO; L];
                for (s, p) in v.iter_mut().enumerate() {
                    for (j, c) in p.c.iter_mut().enumerate() {
                        *c = ((s * 7919 + j * 104_729) % 8_380_417) as i32;
                    }
                }
                let v_hat = ntt_vec(&v);
                let held = matrix_apply(&expand_a(&rho), &v_hat);
                for (r, expected) in held.iter().enumerate() {
                    assert_eq!(&StreamedMatrix(&rho).row_times(r, &v_hat), expected, "row {r}");
                    assert_eq!(&HeldMatrix::new(&rho).row_times(r, &v_hat), expected, "row {r}");
                }
            }

            /// Signing and verification agree with the forms that held the key
            /// and the hints whole, for this parameter set.
            ///
            /// Signatures must be byte-identical, deterministic and hedged, over
            /// several keys and messages, so every attempt count that occurs is
            /// covered. Verification must give the same answer on valid
            /// signatures and on each kind of damage: a flipped bit in the
            /// challenge, in `z`, in the hint indices and in the hint counts,
            /// and the wrong message.
            #[test]
            fn signing_and_verification_match_the_held_forms() {
                let mut checked = 0;
                for key_seed in 0..4u8 {
                    let mut pk = [0u8; PUBLIC_KEY_LEN];
                    let mut sk = [0u8; SECRET_KEY_LEN];
                    assert!(keygen(&[key_seed.wrapping_mul(41) ^ 0x6d; 32], &mut pk, &mut sk));
                    for msg_seed in 0..6u8 {
                        let msg = [msg_seed; 19];
                        let rnd = [msg_seed.wrapping_mul(3) ^ key_seed; 32];
                        for rnd in [[0u8; 32], rnd] {
                            let mut a = [0u8; SIGNATURE_LEN];
                            let mut b = [0u8; SIGNATURE_LEN];
                            let mut c = [0u8; SIGNATURE_LEN];
                            let ok_a = sign_framed::<false>(&sk, DOMAIN_PURE, &[&msg], b"ctx", &rnd, &mut a);
                            let ok_b =
                                sign_framed_held(&sk, DOMAIN_PURE, &[&msg], b"ctx", &rnd, &mut b);
                            let ok_c = sign_framed::<true>(&sk, DOMAIN_PURE, &[&msg], b"ctx", &rnd, &mut c);
                            assert!(ok_a && ok_b && ok_c);
                            assert_eq!(a[..], b[..], "key {key_seed}, message {msg_seed}");
                            assert_eq!(c[..], b[..], "streamed, key {key_seed}, message {msg_seed}");

                            let hint_at = SIGNATURE_LEN - OMEGA - K;
                            let damage = [None, Some(0), Some(C_TILDE_LEN + 5), Some(hint_at), Some(SIGNATURE_LEN - 1)];
                            for at in damage {
                                let mut s = a;
                                if let Some(at) = at {
                                    s[at] ^= 1;
                                }
                                for m in [&msg[..], b"another message"] {
                                    let reference = verify_framed_held(&pk, DOMAIN_PURE, &[m], b"ctx", &s);
                                    assert_eq!(
                                        verify_framed::<false>(&pk, DOMAIN_PURE, &[m], b"ctx", &s),
                                        reference,
                                        "key {key_seed}, message {msg_seed}, damage {at:?}"
                                    );
                                    assert_eq!(
                                        verify_framed::<true>(&pk, DOMAIN_PURE, &[m], b"ctx", &s),
                                        reference,
                                        "streamed, key {key_seed}, message {msg_seed}, damage {at:?}"
                                    );
                                }
                            }
                            assert!(verify_framed::<false>(&pk, DOMAIN_PURE, &[&msg], b"ctx", &a));
                            assert!(verify_framed::<true>(&pk, DOMAIN_PURE, &[&msg], b"ctx", &a));
                            checked += 1;
                        }
                    }
                }
                assert_eq!(checked, 48, "the comparison did not run");
            }

            /// `w1'` as verification computed it before [`w1_encoded`]: two
            /// inverse transforms a row, `c * t1` subtracted after them, and
            /// `UseHint` over every coefficient by the portable
            /// [`use_hint_poly`].
            fn w1_reference(
                pk: &[u8; PUBLIC_KEY_LEN],
                c_tilde: &[u8; C_TILDE_LEN],
                z: &[Poly; L],
                hints: &[HintRow; K],
            ) -> [u8; K * W1_LEN] {
                let mut rho = [0u8; 32];
                rho.copy_from_slice(&pk[..32]);
                let mut c = sample_in_ball(c_tilde, TAU);
                c.ntt();
                let z_hat = ntt_vec(z);
                let a = expand_a(&rho);
                let mut out = [0u8; K * W1_LEN];
                for (r, chunk) in out.chunks_mut(W1_LEN).enumerate() {
                    let mut t1 = Poly::ZERO;
                    simple_bit_unpack(&pk[32 + r * T1_LEN..][..T1_LEN], T1_BITS, &mut t1);
                    for coeff in t1.c.iter_mut() {
                        *coeff <<= D;
                    }
                    t1.ntt();
                    let mut acc = Poly::ZERO;
                    for (cell, v) in a[r].iter().zip(z_hat.iter()) {
                        acc = acc.add(&cell.pointwise(v));
                    }
                    acc.reduce();
                    acc.inv_ntt();
                    let mut w = acc.sub(&scale(&c, &t1));
                    w.normalize();
                    let w1 = use_hint_poly(&hint_bools(&hints[r]), &w, GAMMA2);
                    simple_bit_pack(&w1, w1_bits(GAMMA2), chunk);
                }
                out
            }

            /// [`z_within_bound`] at its edges, for this parameter set: one
            /// coefficient at `gamma1 - beta` or `-(gamma1 - beta)` is
            /// refused, and at `gamma1 - beta - 1` or its negative accepted,
            /// with every other coefficient zero or at the accepted edges,
            /// in the first, a middle and the last row, at the first, a
            /// middle and the last position.
            #[test]
            fn z_bound_is_exact() {
                let edge = GAMMA1 - BETA;
                let mut checked = 0;
                for fill in [0, edge - 1, -(edge - 1)] {
                    for row in [0, L / 2, L - 1] {
                        for at in [0, N / 2 + 1, N - 1] {
                            for (value, accepted) in
                                [(edge, false), (-edge, false), (edge - 1, true), (-(edge - 1), true)]
                            {
                                let mut z = [Poly::ZERO; L];
                                for p in z.iter_mut() {
                                    p.c = [fill; N];
                                }
                                z[row].c[at] = value;
                                assert_eq!(
                                    z_within_bound(&z),
                                    accepted,
                                    "fill {fill}, row {row}, position {at}, value {value}"
                                );
                                checked += 1;
                            }
                        }
                    }
                }
                assert_eq!(checked, 3 * 3 * 3 * 4, "the comparison did not run");
            }

            /// Verification's `w1'` against [`w1_reference`], byte for byte,
            /// held and streamed, over random keys and messages: for each
            /// valid signature, then with the challenge changed, with hints
            /// set, cleared and moved, and with `z` changed inside its bound,
            /// each of which gives a `w1'` unrelated to the signer's. Then
            /// the verdict against [`verify_framed_held`] for those and for
            /// damage verification refuses: `z` at its bound, a hint index
            /// out of order, a count past `omega`. A verdict on `z` at its
            /// bound would also be a rejection if the bound check were wrong,
            /// since the changed `z` changes `w1'` and the challenge no longer
            /// matches; [`z_bound_is_exact`] tests the check itself.
            #[test]
            fn verification_w1_matches_the_two_transform_form() {
                let mut x = 0x7631_5f76_6572_6966u64;
                let mut next = move || {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x
                };
                let (mut compared, mut hinted, mut verdicts) = (0, 0, 0);
                for _ in 0..6 {
                    let xi: [u8; 32] = core::array::from_fn(|_| next() as u8);
                    let (mut pk, mut sk) = ([0u8; PUBLIC_KEY_LEN], [0u8; SECRET_KEY_LEN]);
                    assert!(keygen(&xi, &mut pk, &mut sk));
                    for _ in 0..4 {
                        let msg: [u8; 24] = core::array::from_fn(|_| next() as u8);
                        let rnd: [u8; 32] = core::array::from_fn(|_| next() as u8);
                        let mut sig = [0u8; SIGNATURE_LEN];
                        assert!(sign(&sk, &msg, b"", &rnd, &mut sig));
                        assert!(verify(&pk, &msg, b"", &sig));

                        let mut c_tilde = [0u8; C_TILDE_LEN];
                        c_tilde.copy_from_slice(&sig[..C_TILDE_LEN]);
                        let mut z = [Poly::ZERO; L];
                        for (i, p) in z.iter_mut().enumerate() {
                            let at = C_TILDE_LEN + i * Z_LEN;
                            bit_unpack(&sig[at..at + Z_LEN], GAMMA1, z_bits(GAMMA1), p);
                        }
                        let mut hints: [HintRow; K] = [[0u8; N / 8]; K];
                        let hint_at = SIGNATURE_LEN - OMEGA - K;
                        assert!(hint_unpack_bits(&sig[hint_at..], OMEGA, &mut hints));

                        for variant in 0..8 {
                            let (mut c2, mut z2, mut h2) = (c_tilde, z, hints);
                            let pick = |n: u64| (n % N as u64) as usize;
                            match variant {
                                0 => {}
                                1 => c2[(next() % C_TILDE_LEN as u64) as usize] ^= 1 << (next() % 8),
                                2 => {
                                    // A hint set in every row.
                                    for row in h2.iter_mut() {
                                        let j = pick(next());
                                        row[j / 8] |= 1 << (j % 8);
                                    }
                                }
                                3 => h2 = [[0u8; N / 8]; K],
                                4 => {
                                    // Every row's hints moved by one place.
                                    for row in h2.iter_mut() {
                                        let mut moved = [0u8; N / 8];
                                        for j in 0..N {
                                            if (row[j / 8] >> (j % 8)) & 1 == 1 {
                                                let k = (j + 1) % N;
                                                moved[k / 8] |= 1 << (k % 8);
                                            }
                                        }
                                        *row = moved;
                                    }
                                }
                                5 => h2 = [[0xff; N / 8]; K],
                                _ => {
                                    // `z` changed inside its bound.
                                    let b = GAMMA1 - BETA - 1;
                                    for p in z2.iter_mut() {
                                        let j = pick(next());
                                        p.c[j] = (next() % (2 * b as u64 + 1)) as i32 - b;
                                    }
                                }
                            }
                            hinted += h2.iter().flatten().map(|b| b.count_ones()).sum::<u32>();
                            let want = w1_reference(&pk, &c2, &z2, &h2);
                            let (mut za, mut zb, mut zc, mut zd) = (z2, z2, z2, z2);
                            let pvk_held = PreparedVerifyingKey::new(&pk).unwrap();
                            let pvk_streamed = PreparedVerifyingKey::new_streamed(&pk).unwrap();
                            assert_eq!(w1_encoded::<false>(&pk, &c2, &mut za, &h2), want, "held, variant {variant}");
                            assert_eq!(w1_encoded::<true>(&pk, &c2, &mut zb, &h2), want, "streamed, variant {variant}");
                            assert_eq!(pvk_held.w1_encoded(&c2, &mut zc, &h2), want, "prepared held, variant {variant}");
                            assert_eq!(pvk_streamed.w1_encoded(&c2, &mut zd, &h2), want, "prepared streamed, variant {variant}");
                            compared += 1;
                        }

                        // Damage to the encoded signature, verdict for verdict.
                        let z_first = C_TILDE_LEN;
                        let pick_z = |n: u64| (n % N as u64) as usize;
                        let mut damaged = std::vec::Vec::new();
                        let mut s = sig;
                        s[(next() % C_TILDE_LEN as u64) as usize] ^= 1;
                        damaged.push(s);
                        for bound in [GAMMA1 - BETA, -(GAMMA1 - BETA)] {
                            // One coefficient of z[0] at the bound, which is refused
                            // (by the challenge too: `z_bound_is_exact` tests the check).
                            let mut s = sig;
                            let mut z0 = z[0];
                            z0.c[pick_z(next())] = bound;
                            bit_pack(&z0, GAMMA1, z_bits(GAMMA1), &mut s[z_first..z_first + Z_LEN]);
                            assert!(!verify(&pk, &msg, b"", &s), "z at the bound is refused");
                            damaged.push(s);
                        }
                        let mut s = sig;
                        s[SIGNATURE_LEN - 1] = (OMEGA + 1) as u8;
                        damaged.push(s);
                        let mut s = sig;
                        if s[SIGNATURE_LEN - K] >= 2 {
                            s.swap(hint_at, hint_at + 1);
                            damaged.push(s);
                        }
                        let mut s = sig;
                        s[hint_at + (next() % OMEGA as u64) as usize] ^= 1 << (next() % 8);
                        damaged.push(s);
                        damaged.push(sig);
                        for (n, s) in damaged.iter().enumerate() {
                            let want = verify_framed_held(&pk, DOMAIN_PURE, &[&msg], b"", s);
                            assert_eq!(verify(&pk, &msg, b"", s), want, "damage {n}");
                            assert_eq!(verify_streamed(&pk, &msg, b"", s), want, "streamed, damage {n}");
                            verdicts += 1;
                        }
                    }
                }
                assert_eq!(compared, 6 * 4 * 8, "the comparison did not run");
                assert!(hinted > 6 * 4 * (OMEGA as u32), "{hinted}");
                assert!(verdicts >= 6 * 4 * 5, "{verdicts}");
            }

            /// Every `_streamed` entry point gives what its default
            /// counterpart gives, byte for byte and verdict for verdict, over
            /// many keys, messages, contexts and hedging values: key
            /// generation, the pure, deterministic, pre-hash (all three
            /// hashes) and external-mu signers, and the three verifiers on
            /// good signatures, on damaged ones and on the wrong message. In
            /// a build without `std` both sides are the same path, and this
            /// only checks that the wrappers pass their arguments through.
            #[test]
            fn the_streamed_entry_points_match_the_defaults() {
                let mut checked = 0;
                for key_seed in 0..12u8 {
                    let xi = [key_seed.wrapping_mul(97) ^ 0x1f; 32];
                    let (mut pk, mut sk) = ([0u8; PUBLIC_KEY_LEN], [0u8; SECRET_KEY_LEN]);
                    let (mut pk_s, mut sk_s) = ([0u8; PUBLIC_KEY_LEN], [0u8; SECRET_KEY_LEN]);
                    assert!(keygen(&xi, &mut pk, &mut sk));
                    assert!(keygen_streamed(&xi, &mut pk_s, &mut sk_s));
                    assert_eq!(pk[..], pk_s[..], "pk, key {key_seed}");
                    assert_eq!(sk[..], sk_s[..], "sk, key {key_seed}");
                    for msg_seed in 0..4u8 {
                        let msg: std::vec::Vec<u8> =
                            (0..(msg_seed as usize * 37)).map(|i| (i as u8) ^ key_seed).collect();
                        let ctx = [msg_seed; 3];
                        let ctx = &ctx[..msg_seed as usize % 4];
                        let rnd = [msg_seed.wrapping_mul(7) ^ key_seed; 32];
                        let mut m = [0u8; MU_LEN];
                        assert!(mu(&pk, &msg, ctx, &mut m));

                        let mut sigs = std::vec::Vec::new();
                        let (mut a, mut b) = ([0u8; SIGNATURE_LEN], [0u8; SIGNATURE_LEN]);
                        assert!(sign(&sk, &msg, ctx, &rnd, &mut a));
                        assert!(sign_streamed(&sk, &msg, ctx, &rnd, &mut b));
                        assert_eq!(a[..], b[..], "sign, key {key_seed}, message {msg_seed}");
                        sigs.push((a, None));
                        assert!(sign_deterministic(&sk, &msg, ctx, &mut a));
                        assert!(sign_deterministic_streamed(&sk, &msg, ctx, &mut b));
                        assert_eq!(a[..], b[..], "deterministic, key {key_seed}, message {msg_seed}");
                        sigs.push((a, None));
                        assert!(sign_mu(&sk, &m, &rnd, &mut a));
                        assert!(sign_mu_streamed(&sk, &m, &rnd, &mut b));
                        assert_eq!(a[..], b[..], "sign_mu, key {key_seed}, message {msg_seed}");
                        sigs.push((a, None));
                        for ph in [PreHash::Sha256, PreHash::Sha384, PreHash::Sha512] {
                            assert!(sign_prehash(&sk, &msg, ctx, ph, &rnd, &mut a));
                            assert!(sign_prehash_streamed(&sk, &msg, ctx, ph, &rnd, &mut b));
                            assert_eq!(a[..], b[..], "{ph:?}, key {key_seed}, message {msg_seed}");
                            sigs.push((a, Some(ph)));
                        }

                        let hint_at = SIGNATURE_LEN - OMEGA - K;
                        for (sig, ph) in &sigs {
                            for at in [None, Some(1), Some(C_TILDE_LEN + 9), Some(hint_at), Some(SIGNATURE_LEN - 1)] {
                                let mut s = *sig;
                                if let Some(at) = at {
                                    s[at] ^= 0x10;
                                }
                                for message in [&msg[..], b"not the message"] {
                                    let (want, got) = match ph {
                                        None => (
                                            verify(&pk, message, ctx, &s),
                                            verify_streamed(&pk, message, ctx, &s),
                                        ),
                                        Some(ph) => (
                                            verify_prehash(&pk, message, ctx, *ph, &s),
                                            verify_prehash_streamed(&pk, message, ctx, *ph, &s),
                                        ),
                                    };
                                    assert_eq!(want, got, "key {key_seed}, message {msg_seed}, {ph:?}, {at:?}");
                                    if at.is_none() && message == &msg[..] {
                                        assert!(want, "a good signature, key {key_seed}, {ph:?}");
                                    }
                                }
                                assert_eq!(
                                    verify_mu(&pk, &m, &s),
                                    verify_mu_streamed(&pk, &m, &s),
                                    "verify_mu, key {key_seed}, message {msg_seed}, {at:?}"
                                );
                                checked += 1;
                            }
                        }
                    }
                }
                assert_eq!(checked, 12 * 4 * 6 * 5, "the comparison did not run");
            }

            /// What `SignHeap`'s drop runs wipes every secret it holds after a
            /// signature, and leaves `A`, which is public, as it was.
            #[test]
            fn the_signing_heap_wipes_its_secrets() {
                let mut pk = [0u8; PUBLIC_KEY_LEN];
                let mut sk = [0u8; SECRET_KEY_LEN];
                assert!(keygen(&[0x3d; 32], &mut pk, &mut sk));
                let mut rho = [0u8; 32];
                rho.copy_from_slice(&sk[..32]);
                let mut heap = SignHeap::new(&rho, &sk).expect("a generated key is in range");
                let mut sig = [0u8; SIGNATURE_LEN];
                {
                    let (a, secrets, z, w) = heap.parts(&sk);
                    // Signing wipes `z` and `w` itself; refill them so the
                    // heap's own wipe is what is tested.
                    assert!(sign_attempts(&a, &secrets, &mut HeldMask(z), w, &[1; MU_LEN], &[2; 64], &mut sig));
                }
                for p in heap.0.iter_mut().skip(HEAP_Z) {
                    p.c[0] = 1;
                }
                assert!(heap.0[HEAP_S..].iter().all(|p| p.c.iter().any(|&c| c != 0)), "nothing to wipe");
                heap.wipe();
                assert!(heap.0[HEAP_S..].iter().all(|p| *p == Poly::ZERO), "a secret survived");
                let mut a = std::vec![Poly::ZERO; K * L];
                sample_a(&rho, &mut a);
                assert_eq!(heap.0[..HEAP_S], a[..], "A changed");
                assert_eq!(heap.0.len(), HEAP_LEN);
            }

            /// Signing over `A`, the secrets and `y` streamed, as a build without
            /// `std` does, gives the same signatures as over them held, as a
            /// build with `std` does, and so does streaming `y` alone, over
            /// keys, messages and hedging values
            /// enough to cover every attempt count that occurs. The ACVP
            /// vectors run only the form the test build chose.
            #[test]
            fn streamed_and_held_sources_sign_alike() {
                let mut checked = 0;
                for key_seed in 0..3u8 {
                    let mut pk = [0u8; PUBLIC_KEY_LEN];
                    let mut sk = [0u8; SECRET_KEY_LEN];
                    assert!(keygen(&[key_seed ^ 0x4e; 32], &mut pk, &mut sk));
                    let mut rho = [0u8; 32];
                    rho.copy_from_slice(&sk[..32]);
                    let mut heap = SignHeap::new(&rho, &sk).expect("a generated key is in range");
                    let streamed = (StreamedMatrix(&rho), StreamedSecrets(&sk));
                    for n in 0..8u8 {
                        let mu = [n.wrapping_mul(53) ^ key_seed; MU_LEN];
                        let rho_prime = [n ^ 0x90; 64];
                        let (mut a, mut b, mut c) =
                            ([0u8; SIGNATURE_LEN], [0u8; SIGNATURE_LEN], [0u8; SIGNATURE_LEN]);
                        {
                            let (ha, hs, z, w) = heap.parts(&sk);
                            assert!(sign_attempts(&ha, &hs, &mut HeldMask(z), w, &mu, &rho_prime, &mut a));
                            // Held A and secrets, streamed y: the y forms alone.
                            let mut w2 = [Poly::ZERO; K];
                            assert!(sign_attempts(&ha, &hs, &mut StreamedMask, &mut w2, &mu, &rho_prime, &mut c));
                        }
                        let mut w = [Poly::ZERO; K];
                        assert!(sign_attempts(
                            &streamed.0,
                            &streamed.1,
                            &mut StreamedMask,
                            &mut w,
                            &mu,
                            &rho_prime,
                            &mut b
                        ));
                        assert_eq!(a[..], b[..], "key {key_seed}, message {n}");
                        assert_eq!(a[..], c[..], "key {key_seed}, message {n}, streamed y");
                        assert!(verify_mu(&pk, &mu, &a));
                        checked += 1;
                    }
                }
                assert_eq!(checked, 24, "the comparison did not run");
            }

            /// `t1` from the public key must reconstruct `t` together with `t0`.
            ///
            /// This is the link between key generation and verification:
            /// verification uses `t1 * 2^d` as a stand-in for `t`, and the
            /// difference it ignores is exactly what the hints cover. `t` is
            /// rebuilt here from the held matrix, so key generation's row-at-a-time
            /// encoding is checked against the form it replaced, for every set.
            #[test]
            fn the_public_key_and_t0_reconstruct_t() {
                let mut pk = [0u8; PUBLIC_KEY_LEN];
                let mut sk = [0u8; SECRET_KEY_LEN];
                assert!(keygen(&[0x3c; 32], &mut pk, &mut sk));
                let decoded = sk_decode(&sk);
                let mut t1 = [Poly::ZERO; K];
                for (p, chunk) in t1.iter_mut().zip(pk[32..].chunks(T1_LEN)) {
                    simple_bit_unpack(chunk, T1_BITS, p);
                }

                let mut rho = [0u8; 32];
                rho.copy_from_slice(&pk[..32]);
                assert_eq!(decoded.rho, rho, "rho is shared by both halves");
                let mut t = matrix_apply(&expand_a(&rho), &ntt_vec(&decoded.s1));
                for (ti, s) in t.iter_mut().zip(decoded.s2.iter()) {
                    *ti = ti.add(s);
                    ti.normalize();
                }
                for i in 0..K {
                    for j in 0..N {
                        assert_eq!(
                            (t1[i].c[j] * (1 << D) + decoded.t0[i].c[j]).rem_euclid($crate::poly::Q),
                            t[i].c[j],
                            "t does not reconstruct at ({i},{j})"
                        );
                    }
                }
            }

            /// The held-matrix PCT catches a corrupted byte in every region
            /// of `pk` (`rho`, `t1`) and `sk` (`rho`, `tr`, `s1`, `s2`, `t0`),
            /// as well as a simultaneous `rho` mismatch against the cached `A`.
            #[cfg(feature = "std")]
            #[test]
            fn pct_with_held_matrix_catches_every_corruption() {
                const PROBE: &[u8] = b"ic-mldsa/pairwise-consistency";
                for seed in 0..4u8 {
                    let xi = [seed.wrapping_mul(31) ^ 0x2a; 32];
                    let mut pk = [0u8; PUBLIC_KEY_LEN];
                    let mut sk = [0u8; SECRET_KEY_LEN];
                    let mut heap = SignHeap::zeroed();
                    let rho = keygen_inner_held(&xi, &mut pk, &mut sk, &mut heap);
                    assert!(
                        pct_with_held_matrix(&pk, &sk, &rho, PROBE, &mut heap),
                        "uncorrupted pair must pass PCT, seed {seed}"
                    );

                    // Corrupt `pk` (`rho` and `t1`) and `sk` (`rho`, `tr`, `s1`)
                    // by a single bit: every one must fail PCT.
                    for (label, in_pk, at) in [
                        ("pk rho start", true, 0usize),
                        ("pk rho end", true, 31),
                        ("pk t1 start", true, 32),
                        ("pk t1 end", true, PUBLIC_KEY_LEN - 1),
                        ("sk rho start", false, 0usize),
                        ("sk rho end", false, 31),
                        ("sk tr start", false, 64),
                        ("sk tr end", false, 127),
                        ("sk s1 start", false, SK_S1_AT),
                        ("sk s1 end", false, SK_S2_AT - 1),
                    ] {
                        let (mut bad_pk, mut bad_sk) = (pk, sk);
                        if in_pk {
                            bad_pk[at] ^= 0x01;
                        } else {
                            bad_sk[at] ^= 0x01;
                        }
                        assert!(
                            !pct_with_held_matrix(&bad_pk, &bad_sk, &rho, PROBE, &mut heap),
                            "PCT accepted corrupted {label}, seed {seed}"
                        );
                        assert!(
                            !pct_streamed(&bad_pk, &bad_sk, PROBE),
                            "streamed PCT accepted corrupted {label}, seed {seed}"
                        );
                    }

                    // Corrupt `sk` `s2` out of `[-eta, eta]` (`0xff` exceeds `2*eta`
                    // for both eta=2 and eta=4) and corrupt `t0` by flipping every
                    // bit in the region (a single LSB flip in `s2` or `t0` changes
                    // `w - c*s2 + c*t0` by at most `±1` per coefficient and can still
                    // yield a valid signature under FIPS 204): held-matrix PCT must
                    // reject both and agree with streamed PCT on single-bit flips too.
                    for (label, at) in [
                        ("sk s2 start", SK_S2_AT),
                        ("sk s2 end", SK_T0_AT - 1),
                    ] {
                        let mut bad_sk = sk;
                        bad_sk[at] = 0xff;
                        assert!(
                            !pct_with_held_matrix(&pk, &bad_sk, &rho, PROBE, &mut heap),
                            "PCT accepted out-of-range {label}, seed {seed}"
                        );
                        assert!(
                            !pct_streamed(&pk, &bad_sk, PROBE),
                            "streamed PCT accepted out-of-range {label}, seed {seed}"
                        );
                        let mut bit_sk = sk;
                        bit_sk[at] ^= 0x01;
                        assert_eq!(
                            pct_with_held_matrix(&pk, &bit_sk, &rho, PROBE, &mut heap),
                            pct_streamed(&pk, &bit_sk, PROBE),
                            "held and streamed PCT disagreed on {label}, seed {seed}"
                        );
                    }
                    {
                        let mut bad_sk = sk;
                        for b in &mut bad_sk[SK_T0_AT..SECRET_KEY_LEN] {
                            *b ^= 0xff;
                        }
                        assert!(
                            !pct_with_held_matrix(&pk, &bad_sk, &rho, PROBE, &mut heap),
                            "PCT accepted corrupted sk t0, seed {seed}"
                        );
                        assert!(
                            !pct_streamed(&pk, &bad_sk, PROBE),
                            "streamed PCT accepted corrupted sk t0, seed {seed}"
                        );
                        for (label, at) in [("sk t0 start", SK_T0_AT), ("sk t0 end", SECRET_KEY_LEN - 1)] {
                            let mut bit_sk = sk;
                            bit_sk[at] ^= 0x01;
                            assert_eq!(
                                pct_with_held_matrix(&pk, &bit_sk, &rho, PROBE, &mut heap),
                                pct_streamed(&pk, &bit_sk, PROBE),
                                "held and streamed PCT disagreed on {label}, seed {seed}"
                            );
                        }
                    }

                    // Even if both `pk[..32]` and `sk[..32]` are altered identically
                    // so they still match each other, they no longer match `A`'s `rho`.
                    let mut bad_pk = pk;
                    let mut bad_sk = sk;
                    bad_pk[7] ^= 0x80;
                    bad_sk[7] ^= 0x80;
                    assert!(
                        !pct_with_held_matrix(&bad_pk, &bad_sk, &rho, PROBE, &mut heap),
                        "PCT accepted mismatched rho against cached A, seed {seed}"
                    );
                }
            }

            /// Overlapped `keygen` matches `keygen_streamed` byte for byte at
            /// both 4-lane and 8-lane Keccak widths.
            #[cfg(feature = "std")]
            #[test]
            fn overlapped_keygen_matches_streamed_at_both_widths() {
                for width in [4usize, 8] {
                    $crate::lanes::WIDTH.with(|w| w.set(width));
                    for seed in 0..4u8 {
                        let xi = [seed.wrapping_mul(53) ^ 0x8c; 32];
                        let (mut pk, mut sk) = ([0u8; PUBLIC_KEY_LEN], [0u8; SECRET_KEY_LEN]);
                        let (mut pk_s, mut sk_s) = ([0u8; PUBLIC_KEY_LEN], [0u8; SECRET_KEY_LEN]);
                        assert!(keygen(&xi, &mut pk, &mut sk));
                        assert!(keygen_streamed(&xi, &mut pk_s, &mut sk_s));
                        assert_eq!(pk, pk_s, "pk, width {width}, seed {seed}");
                        assert_eq!(sk, sk_s, "sk, width {width}, seed {seed}");
                    }
                    $crate::lanes::WIDTH.with(|w| w.set(0));
                }
            }
        }

        /// Generate a key pair from a 32-byte seed.
        ///
        /// Deterministic in `xi`: the same seed always gives the same key, which is
        /// what makes a future ACVP key generation vector able to check this at all.
        ///
        /// Returns `false` if the pairwise consistency test fails, in which case the
        /// buffers are cleared rather than left holding a key that does not work. That
        /// test is why this returns anything at all; FIPS 140-3 requires it on a
        /// generated asymmetric key pair, and a function that performed it but gave the
        /// caller no way to learn the answer would be performing it for nobody.
        #[must_use = "a false return means the key pair failed its consistency test"]
        pub fn keygen(
            xi: &[u8; SEED_LEN],
            pk: &mut [u8; PUBLIC_KEY_LEN],
            sk: &mut [u8; SECRET_KEY_LEN],
        ) -> bool {
            keygen_with::<false>(xi, pk, sk)
        }

        /// [`keygen`], allocating nothing, in every build.
        ///
        /// The same key pair, byte for byte, by the path a build without
        /// `std` takes: `A` and `s2` are sampled row by row where they are
        /// used, and the consistency check signs and verifies with
        /// [`sign_streamed`] and [`verify_streamed`]. With `std` it is
        /// slower than [`keygen`] (see
        /// [Allocation-free entry points](crate#allocation-free-entry-points));
        /// without `std` the two are the same function. Use it where a heap
        /// allocation is not allowed, not as a default.
        #[must_use = "a false return means the key pair failed its consistency test"]
        pub fn keygen_streamed(
            xi: &[u8; SEED_LEN],
            pk: &mut [u8; PUBLIC_KEY_LEN],
            sk: &mut [u8; SECRET_KEY_LEN],
        ) -> bool {
            keygen_with::<true>(xi, pk, sk)
        }

        /// [`keygen`] and [`keygen_streamed`]: see "Where `A` is held".
        fn keygen_with<const STREAMED: bool>(
            xi: &[u8; SEED_LEN],
            pk: &mut [u8; PUBLIC_KEY_LEN],
            sk: &mut [u8; SECRET_KEY_LEN],
        ) -> bool {
            if ic_core::module::in_error_state() {
                return false;
            }
            // The consistency probe's signature and verification below run
            // outside `keygen_inner`'s guards, on values derived from the new
            // secret key: the vector registers are cleared after them too.
            let _wipe = ic_core::vregs::Wipe::new();
            const PROBE: &[u8] = b"ic-mldsa/pairwise-consistency";

            // Sign a fixed message and verify it against the finished `pk` and
            // `sk` byte buffers (FIPS 140-3 §10.3.A.2). With `std` and
            // `!STREAMED`, `keygen_inner_held` and `pct_with_held_matrix` share
            // one heap allocation holding the public NTT matrix `A` (whose seed
            // `rho` is verified against both `pk[..32]` and `sk[..32]`), while
            // decoding every secret and public component afresh from `sk`/`pk`.
            #[cfg(feature = "std")]
            let ok = if !STREAMED {
                let mut heap = SignHeap::zeroed();
                let rho = keygen_inner_held(xi, pk, sk, &mut heap);
                let ok = pct_with_held_matrix(pk, sk, &rho, PROBE, &mut heap);
                drop(heap);
                ok
            } else {
                keygen_inner_streamed(xi, pk, sk);
                pct_streamed(pk, sk, PROBE)
            };

            #[cfg(not(feature = "std"))]
            let ok = {
                let _ = STREAMED;
                keygen_inner_streamed(xi, pk, sk);
                pct_streamed(pk, sk, PROBE)
            };

            if !ok {
                pk.fill(0);
                sk.fill(0);
                // The module disagrees with itself: that ends the module, not
                // only this call.
                ic_core::module::enter_error_state();
            }
            // Key generation, PCT signing, and PCT verification each run in
            // their own `inline(never)` frame below this one, so a single scrub
            // here covers all three.
            #[cfg(feature = "std")]
            ic_core::stack_scrub::<{ crate::scheme::STACK_SCRUB }>();
            ok
        }

        /// Hosted `keygen` body: populates `pk`, `sk`, and the public NTT
        /// matrix `A` in `heap.0[..HEAP_S]`, wiping all secret scratch in
        /// `heap` before returning `rho`.
        ///
        /// Kept out of line so its frame is gone before `pct_with_held_matrix`
        /// runs, rather than sitting underneath the PCT frame.
        #[cfg(feature = "std")]
        #[inline(never)]
        fn keygen_inner_held(
            xi: &[u8; SEED_LEN],
            pk: &mut [u8; PUBLIC_KEY_LEN],
            sk: &mut [u8; SECRET_KEY_LEN],
            heap: &mut SignHeap,
        ) -> [u8; 32] {
            // Intel's MCDT mitigation and a vector-register clear, for the
            // whole operation: see `crate::scheme::mcdt_and_wipe`.
            let _guards = crate::scheme::mcdt_and_wipe();
            // The k and l bytes are part of the hash input: two parameter sets
            // with the same seed must not share an expansion.
            let mut expanded = [0u8; 128];
            h(&[xi, &[K as u8], &[L as u8]], &mut expanded);
            let mut rho = [0u8; 32];
            let mut rho_prime = [0u8; 64];
            let mut key = [0u8; 32];
            rho.copy_from_slice(&expanded[..32]);
            rho_prime.copy_from_slice(&expanded[32..96]);
            key.copy_from_slice(&expanded[96..]);
            expanded.zeroize();

            pk[..32].copy_from_slice(&rho);
            sk[..32].copy_from_slice(&rho);
            sk[32..64].copy_from_slice(&key);
            key.zeroize();

            let (a_slice, rest) = heap.0.split_at_mut(HEAP_S);
            let s_buf = &mut rest[..L + K];
            if $crate::lanes::parallel() {
                let mut tr = [0u8; 64];
                $crate::lanes::keygen_with_hash::<K, L>(
                    &rho,
                    &rho_prime,
                    ETA,
                    ETA_BITS,
                    a_slice,
                    s_buf,
                    pk,
                    &mut sk[SK_S1_AT..],
                    &mut tr,
                );
                sk[64..128].copy_from_slice(&tr);
            } else {
                expand_s(&rho_prime, s_buf);
                let (s1_hat, s2_drawn) = s_buf.split_at_mut(L);
                for (p, chunk) in s1_hat.iter_mut().zip(sk[SK_S1_AT..SK_S2_AT].chunks_mut(S_LEN)) {
                    bit_pack(p, ETA, ETA_BITS, chunk);
                    p.ntt();
                }
                sample_a(&rho, a_slice);
                let a = HeldRows(a_slice);
                let mut t1 = Poly::ZERO;
                let mut t0 = Poly::ZERO;
                for (r, s2) in s2_drawn.iter().enumerate() {
                    bit_pack(s2, ETA, ETA_BITS, &mut sk[SK_S2_AT + r * S_LEN..][..S_LEN]);
                    let mut t = a.row_times(r, s1_hat);
                    t.add_assign(s2);
                    t.normalize();
                    power2round_normalized_poly(&t, &mut t1, &mut t0);
                    simple_bit_pack(&t1, T1_BITS, &mut pk[32 + r * T1_LEN..][..T1_LEN]);
                    bit_pack(
                        &t0,
                        1 << (D - 1),
                        T0_BITS,
                        &mut sk[SK_T0_AT + r * T0_LEN..][..T0_LEN],
                    );
                    t.zeroize();
                    t0.zeroize();
                }
                let mut tr = [0u8; 64];
                h(&[&pk[..]], &mut tr);
                sk[64..128].copy_from_slice(&tr);
            }
            rho_prime.zeroize();
            // Wipe all secret slots (`s1`, `s2`) so PCT signing cannot see any
            // state left over from key generation and must decode from `sk`.
            heap.wipe();
            rho
        }

        /// Pairwise consistency test (FIPS 140-3 §10.3.A.2) reusing the public
        /// NTT matrix `A` already expanded in `heap.0[..HEAP_S]` for `rho`.
        ///
        /// Validates the finished `pk` and `sk` buffers: verifies both encoded
        /// seeds match `rho`, decodes every secret component (`key`, `tr`,
        /// `s1`, `s2`, `t0`) from `sk` to produce a full signature over
        /// `probe`, and verifies that signature against `pk` (recomputing
        /// `tr = H(pk, 64)` and decoding every `t1` row from `pk`).
        #[cfg(feature = "std")]
        #[inline(never)]
        fn pct_with_held_matrix(
            pk: &[u8; PUBLIC_KEY_LEN],
            sk: &[u8; SECRET_KEY_LEN],
            rho: &[u8; 32],
            probe: &[u8],
            heap: &mut SignHeap,
        ) -> bool {
            if !ic_core::ct::verify(&pk[..32], rho) || !ic_core::ct::verify(&sk[..32], rho) {
                return false;
            }
            let mut sig = [0u8; SIGNATURE_LEN];
            if !pct_sign_with_held_matrix(sk, probe, heap, &mut sig) {
                return false;
            }
            let mut tr = [0u8; 64];
            h(&[&pk[..]], &mut tr);
            let (prefix, ok) = message_prefix(DOMAIN_PURE, b"");
            if !ok {
                return false;
            }
            let mut mu = [0u8; MU_LEN];
            let framed = Framed::new(&tr, &prefix, b"", &[probe]);
            h(framed.as_slice(), &mut mu);
            verify_mu_with(&mu, &sig, |c, z, hints| {
                let a = HeldRows(&heap.0[..HEAP_S]);
                w1_encoded_rows(&a, c, z, hints, |c_hat, r| {
                    let mut t1 = Poly::ZERO;
                    simple_bit_unpack(&pk[32 + r * T1_LEN..][..T1_LEN], T1_BITS, &mut t1);
                    for coeff in t1.c.iter_mut() {
                        *coeff <<= D;
                    }
                    t1.ntt();
                    c_hat.pointwise(&t1)
                })
            })
        }

        /// Signing half of [`pct_with_held_matrix`], out of line so its frame
        /// does not sit under the verification half.
        #[cfg(feature = "std")]
        #[inline(never)]
        fn pct_sign_with_held_matrix(
            sk: &[u8; SECRET_KEY_LEN],
            probe: &[u8],
            heap: &mut SignHeap,
            sig: &mut [u8; SIGNATURE_LEN],
        ) -> bool {
            // Intel's MCDT mitigation and a vector-register clear for the PCT
            // signing phase (same contract as `sign_mu_core`).
            let _guards = crate::scheme::mcdt_and_wipe();
            let (prefix, ok) = message_prefix(DOMAIN_PURE, b"");
            if !ok {
                return false;
            }
            let mut k = SigningKey::EMPTY;
            sk_decode_into(sk, &mut k);
            let mut mu = [0u8; MU_LEN];
            let framed = Framed::new(&k.tr, &prefix, b"", &[probe]);
            h(framed.as_slice(), &mut mu);
            if !heap.load_secrets(sk) {
                heap.wipe();
                return false;
            }
            let mut rho_prime = [0u8; 64];
            h(&[&k.key, &[0u8; 32], &mu], &mut rho_prime);
            let signed = {
                let (a, secrets, z, w) = heap.parts(sk);
                sign_attempts(&a, &secrets, &mut HeldMask(z), w, &mu, &rho_prime, sig)
            };
            rho_prime.zeroize();
            heap.wipe();
            signed
        }

        /// Allocation-free pairwise consistency test for [`keygen_streamed`]
        /// and `no_std` builds. Kept out of line so `sig` lives below
        /// `keygen_with`'s scrub point.
        #[inline(never)]
        fn pct_streamed(
            pk: &[u8; PUBLIC_KEY_LEN],
            sk: &[u8; SECRET_KEY_LEN],
            probe: &[u8],
        ) -> bool {
            let mut sig = [0u8; SIGNATURE_LEN];
            sign_framed_inner::<true>(sk, DOMAIN_PURE, &[probe], b"", &[0u8; 32], &mut sig)
                && verify_framed::<true>(pk, DOMAIN_PURE, &[probe], b"", &sig)
        }

        /// Allocation-free `keygen` body (`keygen_streamed` and `no_std`).
        /// Kept out of line so its frame is gone before `pct_streamed` runs.
        #[inline(never)]
        fn keygen_inner_streamed(
            xi: &[u8; SEED_LEN],
            pk: &mut [u8; PUBLIC_KEY_LEN],
            sk: &mut [u8; SECRET_KEY_LEN],
        ) {
            // Intel's MCDT mitigation and a vector-register clear, for the
            // whole operation: see `crate::scheme::mcdt_and_wipe`.
            let _guards = crate::scheme::mcdt_and_wipe();
            // The k and l bytes are part of the hash input: two parameter sets with the
            // same seed must not share an expansion.
            let mut expanded = [0u8; 128];
            h(&[xi, &[K as u8], &[L as u8]], &mut expanded);
            let mut rho = [0u8; 32];
            let mut rho_prime = [0u8; 64];
            let mut key = [0u8; 32];
            rho.copy_from_slice(&expanded[..32]);
            rho_prime.copy_from_slice(&expanded[32..96]);
            key.copy_from_slice(&expanded[96..]);
            expanded.zeroize();

            // pkEncode and skEncode are written as each piece is produced, so no
            // vector is held longer than the row that needs it. `tr` is the one
            // exception to the order: it hashes the finished public key.
            pk[..32].copy_from_slice(&rho);
            sk[..32].copy_from_slice(&rho);
            sk[32..64].copy_from_slice(&key);
            key.zeroize();

            let mut s1_hat = [Poly::ZERO; L];
            for (i, (p, chunk)) in s1_hat
                .iter_mut()
                .zip(sk[SK_S1_AT..SK_S2_AT].chunks_mut(S_LEN))
                .enumerate()
            {
                *p = rej_bounded_poly(&rho_prime, i as u16, ETA);
                bit_pack(p, ETA, ETA_BITS, chunk);
                p.ntt();
            }

            // t = A*s1 + s2, a row at a time, each row split and encoded at once.
            let a = StreamedMatrix(&rho);
            let mut t1 = Poly::ZERO;
            let mut t0 = Poly::ZERO;
            for r in 0..K {
                let mut s2 = rej_bounded_poly(&rho_prime, (L + r) as u16, ETA);
                bit_pack(&s2, ETA, ETA_BITS, &mut sk[SK_S2_AT + r * S_LEN..][..S_LEN]);

                let mut t = a.row_times(r, &s1_hat);
                t.add_assign(&s2);
                t.normalize();
                power2round_normalized_poly(&t, &mut t1, &mut t0);
                simple_bit_pack(&t1, T1_BITS, &mut pk[32 + r * T1_LEN..][..T1_LEN]);
                bit_pack(&t0, 1 << (D - 1), T0_BITS, &mut sk[SK_T0_AT + r * T0_LEN..][..T0_LEN]);

                s2.zeroize();
                t.zeroize();
                t0.zeroize();
            }
            for p in s1_hat.iter_mut() {
                p.zeroize();
            }
            rho_prime.zeroize();

            let mut tr = [0u8; 64];
            h(&[&pk[..]], &mut tr);
            sk[64..128].copy_from_slice(&tr);
        }

        // # What signing holds
        //
        // With `std`, everything an attempt reuses is held in one heap
        // allocation per signature ([`SignHeap`]): `A`, sampled once; `s1` and
        // `s2`, decoded and transformed once; and the attempt's `y`, which
        // becomes `z = y + c*s1` in place, so the `z` an attempt checks is the
        // `z` it encodes, and `w`. The secret part is wiped when it is dropped,
        // on every return. Holding these on the stack instead took ML-DSA-87
        // signing from 22.8 to 51 KiB, past the depth `STACK_SCRUB` could be
        // trusted to cover; on the heap the stack is back near where it was.
        //
        // Without `std`, and through the `_streamed` entry points in any
        // build, nothing is held: each row of `A` is sampled, and each
        // row of `s1` and `s2` decoded and transformed, where it is used, then
        // wiped ([`StreamedMatrix`], [`StreamedSecrets`]), and `y` is drawn
        // from ExpandMask where it is needed, three times an attempt (for `w`,
        // for the bound check, and to encode `z`; [`StreamedMask`]). Stack is
        // what a small part lacks, and this keeps it to `w` and a few rows.
        // With `std` that path reaches 26 KiB for ML-DSA-87 signing and 34
        // KiB for its key generation (`bench/src/stack.rs`, scrub off), inside
        // `STACK_SCRUB`, which the streamed signers and key generation run
        // under as the default ones do.
        //
        // `t0` is used only by an attempt that has passed both bound checks,
        // almost always the last one, so it stays encoded in `sk` in every
        // build, and each row is decoded and transformed where it is used.

        /// Where signing reads `A` from: [`HeldMatrix`] with `std`,
        /// [`StreamedMatrix`] without.
        trait MatrixSource {
            /// `acc += A[r][s] o v`.
            fn mul_acc(&self, acc: &mut Poly, r: usize, s: usize, v: &Poly);

            /// Row `r` of `A * v`, with `v` given in the transform domain.
            ///
            /// The sum is accumulated in the transform domain and inverted once,
            /// which is both faster and the only arrangement where the Montgomery
            /// bookkeeping works out: `pointwise` contributes `R^-1` and `inv_ntt`
            /// contributes `R`, so a product needs no correction but a bare round
            /// trip does.
            fn row_times(&self, r: usize, v_hat: &[Poly]) -> Poly {
                let mut acc = self.row_sum(r, v_hat);
                acc.inv_ntt();
                acc
            }

            /// [`MatrixSource::row_times`] before its inverse transform: the
            /// sum, reduced, still in the transform domain, where
            /// verification subtracts `c * t1` before its one inverse.
            fn row_sum(&self, r: usize, v_hat: &[Poly]) -> Poly {
                let mut acc = Poly::ZERO;
                for (s, v) in v_hat.iter().enumerate().take(L) {
                    self.mul_acc(&mut acc, r, s, v);
                }
                // Reduced first, as FIPS 204's reference code does. The inverse
                // transform's first lane sums all 256 inputs unreduced; `l` products
                // each just under q can reach 256 * l * q, past i32, which with
                // overflow checks on is a panic. Reducing changes no value mod q.
                reduce_sum(&mut acc);
                acc
            }
        }

        /// Where signing reads `s1`, `s2` and `t0` from: [`HeldSecrets`] with
        /// `std`, [`StreamedSecrets`] without, or [`PreparedSigningKey`] when
        /// all three are already cached in NTT form.
        trait SecretSource {
            /// `c * s1[i]`, with `c` in the transform domain.
            fn c_s1(&self, c_hat: &Poly, i: usize) -> Poly;
            /// `c * s2[i]`, with `c` in the transform domain.
            fn c_s2(&self, c_hat: &Poly, i: usize) -> Poly;
            /// `c * t0[i]`, with `c` in the transform domain.
            fn c_t0(&self, c_hat: &Poly, i: usize) -> Poly;
        }

        /// `A`, sampled once and held on the heap, entry `[r][s]` at
        /// `r * l + s`: four or eight streams at a time where the CPU runs
        /// them as one.
        #[cfg(any(test, feature = "std"))]
        #[derive(Clone)]
        struct HeldMatrix(std::vec::Vec<Poly>);

        #[cfg(any(test, feature = "std"))]
        impl HeldMatrix {
            fn new(rho: &[u8; 32]) -> Self {
                let mut a = std::vec![Poly::ZERO; K * L];
                sample_a(rho, &mut a);
                HeldMatrix(a)
            }
        }

        #[cfg(any(test, feature = "std"))]
        impl MatrixSource for HeldMatrix {
            fn mul_acc(&self, acc: &mut Poly, r: usize, s: usize, v: &Poly) {
                HeldRows(&self.0).mul_acc(acc, r, s, v)
            }
        }

        /// All of `A` into `a`, entry `[r][s]` at `r * l + s`, four or eight
        /// streams at a time where the CPU runs them as one. `a` holds
        /// `k * l` polynomials.
        #[cfg(any(test, feature = "std"))]
        fn sample_a(rho: &[u8; 32], a: &mut [Poly]) {
            if $crate::lanes::parallel() {
                let tasks: [Task<'_>; K * L] = core::array::from_fn(|i| Task::Uniform {
                    rho,
                    index: [(i % L) as u8, (i / L) as u8],
                    slot: i,
                });
                $crate::lanes::run(&tasks, a);
            } else {
                for (i, p) in a.iter_mut().enumerate().take(K * L) {
                    *p = a_entry(rho, i / L, i % L);
                }
            }
        }

        /// `A` held somewhere else, entry `[r][s]` at `r * l + s`.
        #[cfg(any(test, feature = "std"))]
        struct HeldRows<'a>(&'a [Poly]);

        #[cfg(any(test, feature = "std"))]
        impl MatrixSource for HeldRows<'_> {
            fn mul_acc(&self, acc: &mut Poly, r: usize, s: usize, v: &Poly) {
                acc.pointwise_acc(&self.0[r * L + s], v);
            }
        }

        /// `A`, each entry sampled from `rho` where it is used.
        struct StreamedMatrix<'a>(&'a [u8; 32]);

        impl MatrixSource for StreamedMatrix<'_> {
            fn mul_acc(&self, acc: &mut Poly, r: usize, s: usize, v: &Poly) {
                acc.pointwise_acc(&a_entry(self.0, r, s), v);
            }
        }

        /// `A` for key generation and verification, as [`matrix`] chose it.
        enum Matrix<'a> {
            #[cfg(feature = "std")]
            Held(HeldMatrix),
            Streamed(StreamedMatrix<'a>),
        }

        impl MatrixSource for Matrix<'_> {
            fn mul_acc(&self, acc: &mut Poly, r: usize, s: usize, v: &Poly) {
                match self {
                    #[cfg(feature = "std")]
                    Matrix::Held(m) => m.mul_acc(acc, r, s, v),
                    Matrix::Streamed(m) => m.mul_acc(acc, r, s, v),
                }
            }

            // Once per row rather than per entry, so each arm runs its own
            // row's loop; `row_times` reaches it through the default.
            fn row_sum(&self, r: usize, v_hat: &[Poly]) -> Poly {
                match self {
                    #[cfg(feature = "std")]
                    Matrix::Held(m) => m.row_sum(r, v_hat),
                    Matrix::Streamed(m) => m.row_sum(r, v_hat),
                }
            }
        }

        /// `A` for key generation and verification: [`HeldMatrix`] with
        /// `std` unless `STREAMED`, [`StreamedMatrix`] otherwise.
        fn matrix<const STREAMED: bool>(rho: &[u8; 32]) -> Matrix<'_> {
            #[cfg(feature = "std")]
            if !STREAMED {
                return Matrix::Held(HeldMatrix::new(rho));
            }
            Matrix::Streamed(StreamedMatrix(rho))
        }

        /// The `l` polynomials of `ExpandMask(rho', kappa)` into `y`, four or
        /// eight streams at a time where the CPU runs them as one. `y` holds
        /// `l` polynomials.
        #[cfg(any(test, feature = "std"))]
        fn expand_mask(rho_prime: &[u8; 64], kappa: u16, y: &mut [Poly]) {
            if $crate::lanes::parallel() {
                $crate::lanes::expand_mask(rho_prime, kappa, GAMMA1, &mut y[..L]);
            } else {
                for (s, p) in y.iter_mut().enumerate().take(L) {
                    *p = expand_mask_poly(rho_prime, kappa + s as u16, GAMMA1);
                }
            }
        }

        /// `ExpandS`: `s1` into `s[..l]` and `s2` into `s[l..]`, with nonces
        /// `0..l + k` in that order, four or eight streams at a time where the
        /// CPU runs them as one. `s` holds `l + k` polynomials.
        #[cfg(any(test, feature = "std"))]
        fn expand_s(rho_prime: &[u8; 64], s: &mut [Poly]) {
            if $crate::lanes::parallel() {
                let tasks: [Task<'_>; L + K] = core::array::from_fn(|i| Task::Bounded {
                    seed: rho_prime,
                    nonce: (i as u16).to_le_bytes(),
                    eta: ETA,
                    slot: i,
                });
                $crate::lanes::run(&tasks, s);
            } else {
                for (i, p) in s.iter_mut().enumerate().take(L + K) {
                    *p = rej_bounded_poly(rho_prime, i as u16, ETA);
                }
            }
        }

        /// Everything signing holds across its attempts with `std`, in one heap
        /// allocation: `A` (public), then `NTT(s1)` and `NTT(s2)`, then the
        /// attempt's `y`/`z` and `w`. Built from the key with nothing secret on
        /// the stack but one row being decoded. Every polynomial after `A` is
        /// wiped on drop, which runs on every return from signing, the
        /// retry cap and a refused key included (a key whose secrets are out
        /// of range is refused before this is built).
        #[cfg(any(test, feature = "std"))]
        struct SignHeap(std::vec::Vec<Poly>);

        /// Where each part of a [`SignHeap`] starts, and its length.
        #[cfg(any(test, feature = "std"))]
        const HEAP_S: usize = K * L;
        #[cfg(any(test, feature = "std"))]
        const HEAP_Z: usize = HEAP_S + L + K;
        #[cfg(any(test, feature = "std"))]
        const HEAP_W: usize = HEAP_Z + L;
        #[cfg(any(test, feature = "std"))]
        const HEAP_LEN: usize = HEAP_W + K;

        #[cfg(any(test, feature = "std"))]
        impl SignHeap {
            /// Fresh zero-initialised heap allocation sized for `A`, `s1`/`s2`,
            /// `y`/`z`, and `w`.
            fn zeroed() -> Self {
                SignHeap(std::vec![Poly::ZERO; HEAP_LEN])
            }

            /// Decode and NTT `s1` and `s2` from `sk` into `self.0[HEAP_S..HEAP_Z]`,
            /// checking every coefficient lies in `[-eta, eta]` in constant time.
            fn load_secrets(&mut self, sk: &[u8; SECRET_KEY_LEN]) -> bool {
                // s1 and s2 are adjacent in `sk` with the same width, so row
                // `i` of both together is at `SK_S1_AT + i * S_LEN`. A field
                // `x` decodes to `eta - x`, so `x > 2 eta` is a coefficient
                // below `-eta`; as in `secrets_in_range`, no branch depends
                // on one, only on whether any was.
                let mut over = 0i32;
                for (p, chunk) in self.0[HEAP_S..HEAP_Z]
                    .iter_mut()
                    .zip(sk[SK_S1_AT..SK_T0_AT].chunks(S_LEN))
                {
                    bit_unpack(chunk, ETA, ETA_BITS, p);
                    for &c in p.c.iter() {
                        over |= c + ETA;
                    }
                    p.ntt();
                }
                over >= 0
            }

            /// `None`, with nothing secret left behind, if `s1` or `s2` in
            /// `sk` has a coefficient outside [-eta, eta]: the refusal
            /// [`secrets_in_range`] makes, on the values decoded here.
            fn new(rho: &[u8; 32], sk: &[u8; SECRET_KEY_LEN]) -> Option<Self> {
                let mut heap = Self::zeroed();
                sample_a(rho, &mut heap.0[..HEAP_S]);
                heap.load_secrets(sk).then_some(heap)
            }

            /// `A`, the secrets, `y`/`z` and `w`, borrowed apart.
            fn parts<'a>(
                &'a mut self,
                sk: &'a [u8; SECRET_KEY_LEN],
            ) -> (HeldRows<'a>, HeldSecrets<'a>, &'a mut [Poly], &'a mut [Poly]) {
                let (a, rest) = self.0.split_at_mut(HEAP_S);
                let (secrets, rest) = rest.split_at_mut(HEAP_Z - HEAP_S);
                let (z, w) = rest.split_at_mut(HEAP_W - HEAP_Z);
                (HeldRows(a), HeldSecrets(secrets, sk), z, w)
            }
        }

        #[cfg(any(test, feature = "std"))]
        impl SignHeap {
            /// Wipes every polynomial after `A`: the secrets, `y`/`z` and `w`.
            fn wipe(&mut self) {
                for p in self.0.iter_mut().skip(HEAP_S) {
                    p.zeroize();
                }
            }
        }

        #[cfg(any(test, feature = "std"))]
        impl Drop for SignHeap {
            fn drop(&mut self) {
                self.wipe();
            }
        }

        /// `NTT(s1)` then `NTT(s2)` held in a [`SignHeap`], with `t0` decoded
        /// on demand from `sk` only on the accepted attempt.
        #[cfg(any(test, feature = "std"))]
        struct HeldSecrets<'a>(&'a [Poly], &'a [u8; SECRET_KEY_LEN]);

        #[cfg(any(test, feature = "std"))]
        impl SecretSource for HeldSecrets<'_> {
            fn c_s1(&self, c_hat: &Poly, i: usize) -> Poly {
                scale(c_hat, &self.0[i])
            }
            fn c_s2(&self, c_hat: &Poly, i: usize) -> Poly {
                scale(c_hat, &self.0[L + i])
            }
            fn c_t0(&self, c_hat: &Poly, i: usize) -> Poly {
                scale_secret(c_hat, t0_hat(self.1, i))
            }
        }

        /// Where an attempt keeps `y` and `z = y + c*s1`: held with `std`
        /// ([`HeldMask`]), drawn again where needed without ([`StreamedMask`]).
        /// Both give the same integers: `z` is `y + c*s1`, reduced, either way.
        trait Mask {
            /// Starts the attempt at `kappa`.
            fn draw(&mut self, rho_prime: &[u8; 64], kappa: u16);
            /// `NTT(y[s])`, which the caller wipes.
            fn y_hat(&self, rho_prime: &[u8; 64], kappa: u16, s: usize) -> Poly;
            /// Forms `z[i]` from `cs1 = c * s1[i]`, marking `f` if it exceeds
            /// the bound.
            fn form_z(&mut self, rho_prime: &[u8; 64], kappa: u16, i: usize, cs1: &Poly, f: &mut Flags);
            /// `z[i]` as [`Mask::form_z`] formed it, for encoding, with
            /// `cs1` giving `c * s1[i]` if it has to be formed again.
            fn z(&self, rho_prime: &[u8; 64], kappa: u16, i: usize, cs1: impl FnOnce() -> Poly) -> Poly;
            /// Wipes what is held.
            fn wipe(&mut self);
        }

        /// `y`, then `z` in its place, held in `l` polynomials.
        #[cfg(any(test, feature = "std"))]
        struct HeldMask<'a>(&'a mut [Poly]);

        #[cfg(any(test, feature = "std"))]
        impl Mask for HeldMask<'_> {
            fn draw(&mut self, rho_prime: &[u8; 64], kappa: u16) {
                expand_mask(rho_prime, kappa, self.0);
            }
            fn y_hat(&self, _: &[u8; 64], _: u16, s: usize) -> Poly {
                let mut y = self.0[s];
                y.ntt();
                y
            }
            fn form_z(&mut self, _: &[u8; 64], _: u16, i: usize, cs1: &Poly, f: &mut Flags) {
                form_z(&mut self.0[i], cs1, GAMMA1 - BETA, f);
            }
            fn z(&self, _: &[u8; 64], _: u16, i: usize, _: impl FnOnce() -> Poly) -> Poly {
                self.0[i]
            }
            fn wipe(&mut self) {
                for p in self.0.iter_mut() {
                    p.zeroize();
                }
            }
        }

        /// Nothing held: each `y[i]` drawn from ExpandMask where it is used.
        struct StreamedMask;

        impl Mask for StreamedMask {
            fn draw(&mut self, _: &[u8; 64], _: u16) {}
            fn y_hat(&self, rho_prime: &[u8; 64], kappa: u16, s: usize) -> Poly {
                let mut y = expand_mask_poly(rho_prime, kappa + s as u16, GAMMA1);
                y.ntt();
                y
            }
            fn form_z(&mut self, rho_prime: &[u8; 64], kappa: u16, i: usize, cs1: &Poly, f: &mut Flags) {
                let mut z = expand_mask_poly(rho_prime, kappa + i as u16, GAMMA1);
                form_z(&mut z, cs1, GAMMA1 - BETA, f);
                z.zeroize();
            }
            fn z(&self, rho_prime: &[u8; 64], kappa: u16, i: usize, cs1: impl FnOnce() -> Poly) -> Poly {
                let mut z = expand_mask_poly(rho_prime, kappa + i as u16, GAMMA1);
                let mut c_s1 = cs1();
                z.add_assign(&c_s1);
                c_s1.zeroize();
                z.reduce();
                z
            }
            fn wipe(&mut self) {}
        }

        /// `s1` and `s2` left encoded in `sk`, each row decoded and
        /// transformed at each use and wiped after it.
        struct StreamedSecrets<'a>(&'a [u8; SECRET_KEY_LEN]);

        impl SecretSource for StreamedSecrets<'_> {
            fn c_s1(&self, c_hat: &Poly, i: usize) -> Poly {
                scale_secret(c_hat, s1_hat(self.0, i))
            }
            fn c_s2(&self, c_hat: &Poly, i: usize) -> Poly {
                scale_secret(c_hat, s2_hat(self.0, i))
            }
            fn c_t0(&self, c_hat: &Poly, i: usize) -> Poly {
                scale_secret(c_hat, t0_hat(self.0, i))
            }
        }

        /// The byte-string parts of a decoded signing key.
        struct SigningKey {
            rho: [u8; 32],
            key: [u8; 32],
            tr: [u8; 64],
        }

        impl Drop for SigningKey {
            /// Wipe the secret seed and the key hash when the decoded key goes out
            /// of scope. `rho` is skipped deliberately: it is published in the
            /// verification key, and wiping public material alongside private
            /// material blurs which is which. The secret vectors are not here; each
            /// row is wiped where it is used.
            fn drop(&mut self) {
                self.key.zeroize();
                self.tr.zeroize();
            }
        }

        impl SigningKey {
            const EMPTY: SigningKey = SigningKey {
                rho: [0u8; 32],
                key: [0u8; 32],
                tr: [0u8; 64],
            };
        }

        /// `skDecode`'s byte strings, into storage the caller already holds.
        fn sk_decode_into(sk: &[u8; SECRET_KEY_LEN], out: &mut SigningKey) {
            out.rho.copy_from_slice(&sk[..32]);
            out.key.copy_from_slice(&sk[32..64]);
            out.tr.copy_from_slice(&sk[64..128]);
        }

        /// Whether every coefficient of `s1` and `s2` in `sk` lies in
        /// [-eta, eta].
        ///
        /// FIPS 204's `skDecode` (Algorithm 25) maps every field to
        /// `eta - x`, so an encoding above `2 * eta` decodes to a
        /// coefficient outside the range key generation produces. Such a key
        /// came from no ML-DSA key generation, and Wycheproof expects it to
        /// be refused (`InvalidPrivateKey`). A key from a seed never fails
        /// this.
        ///
        /// No branch depends on a coefficient: the sign bits of
        /// `2 * eta - x` are collected and only the total is tested, and a
        /// refusal says only that the key is malformed.
        fn secrets_in_range(sk: &[u8; SECRET_KEY_LEN]) -> bool {
            let mut over = 0i32;
            let mut p = Poly::ZERO;
            for chunk in sk[SK_S1_AT..SK_T0_AT].chunks(S_LEN) {
                simple_bit_unpack(chunk, ETA_BITS, &mut p);
                for &x in p.c.iter() {
                    over |= 2 * ETA - x;
                }
            }
            p.zeroize();
            over >= 0
        }

        /// `NTT(s1[i])`, decoded from `sk` where it is used.
        fn s1_hat(sk: &[u8; SECRET_KEY_LEN], i: usize) -> Poly {
            let mut p = Poly::ZERO;
            bit_unpack(&sk[SK_S1_AT + i * S_LEN..][..S_LEN], ETA, ETA_BITS, &mut p);
            p.ntt();
            p
        }

        /// `NTT(s2[i])`, decoded from `sk` where it is used.
        fn s2_hat(sk: &[u8; SECRET_KEY_LEN], i: usize) -> Poly {
            let mut p = Poly::ZERO;
            bit_unpack(&sk[SK_S2_AT + i * S_LEN..][..S_LEN], ETA, ETA_BITS, &mut p);
            p.ntt();
            p
        }

        /// `NTT(t0[i])`, decoded from `sk` where it is used.
        fn t0_hat(sk: &[u8; SECRET_KEY_LEN], i: usize) -> Poly {
            let mut p = Poly::ZERO;
            bit_unpack(&sk[SK_T0_AT + i * T0_LEN..][..T0_LEN], 1 << (D - 1), T0_BITS, &mut p);
            p.ntt();
            p
        }

        /// `c * v` for a secret `v`, given transformed, which is wiped after use.
        fn scale_secret(c_hat: &Poly, mut v_hat: Poly) -> Poly {
            let product = scale(c_hat, &v_hat);
            v_hat.zeroize();
            product
        }

        /// The whole key decoded, as signing used to hold it: for the tests, and
        /// for the reference signer they compare against.
        #[cfg(test)]
        struct DecodedKey {
            rho: [u8; 32],
            key: [u8; 32],
            tr: [u8; 64],
            s1: [Poly; L],
            s2: [Poly; K],
            t0: [Poly; K],
        }

        #[cfg(test)]
        fn sk_decode(sk: &[u8; SECRET_KEY_LEN]) -> DecodedKey {
            let mut out = DecodedKey {
                rho: [0u8; 32],
                key: [0u8; 32],
                tr: [0u8; 64],
                s1: [Poly::ZERO; L],
                s2: [Poly::ZERO; K],
                t0: [Poly::ZERO; K],
            };
            out.rho.copy_from_slice(&sk[..32]);
            out.key.copy_from_slice(&sk[32..64]);
            out.tr.copy_from_slice(&sk[64..128]);
            for (p, chunk) in out.s1.iter_mut().zip(sk[SK_S1_AT..SK_S2_AT].chunks(S_LEN)) {
                bit_unpack(chunk, ETA, ETA_BITS, p);
            }
            for (p, chunk) in out.s2.iter_mut().zip(sk[SK_S2_AT..SK_T0_AT].chunks(S_LEN)) {
                bit_unpack(chunk, ETA, ETA_BITS, p);
            }
            for (p, chunk) in out.t0.iter_mut().zip(sk[SK_T0_AT..].chunks(T0_LEN)) {
                bit_unpack(chunk, 1 << (D - 1), T0_BITS, p);
            }
            out
        }

        /// Sign `message` under `sk`, with `rnd` supplying the hedging randomness.
        ///
        /// Pass zeros for the deterministic variant. Returns `false` only if the
        /// context is too long, `s1` or `s2` in `sk` has a coefficient outside
        /// [-eta, eta], or the retry cap is reached; the last means a bug or a
        /// malformed key rather than bad luck.
        #[must_use = "a false return means no signature was produced"]
        pub fn sign(
            sk: &[u8; SECRET_KEY_LEN],
            message: &[u8],
            ctx: &[u8],
            rnd: &[u8; 32],
            sig: &mut [u8; SIGNATURE_LEN],
        ) -> bool {
            sign_framed::<false>(sk, DOMAIN_PURE, &[message], ctx, rnd, sig)
        }

        /// [`sign`], allocating nothing, in every build.
        ///
        /// The same signature, byte for byte, by the path a build without
        /// `std` takes. With `std` it is slower than [`sign`] (see
        /// [Allocation-free entry points](crate#allocation-free-entry-points));
        /// without `std` the two are the same function. Use it where a heap
        /// allocation is not allowed, not as a default.
        #[must_use = "a false return means no signature was produced"]
        pub fn sign_streamed(
            sk: &[u8; SECRET_KEY_LEN],
            message: &[u8],
            ctx: &[u8],
            rnd: &[u8; 32],
            sig: &mut [u8; SIGNATURE_LEN],
        ) -> bool {
            sign_framed::<true>(sk, DOMAIN_PURE, &[message], ctx, rnd, sig)
        }

        /// Sign under HashML-DSA, which signs a digest rather than the message.
        ///
        /// # This is not interchangeable with [`sign`]
        ///
        /// The two variants differ in their domain separator byte, so a HashML-DSA
        /// signature never verifies as a pure one and the reverse is also false. That
        /// is deliberate, and it is why handing a digest to [`sign`] is not a
        /// substitute for this function: it produces something no conforming verifier
        /// accepts. The tests assert both directions of that separation.
        #[must_use = "a false return means no signature was produced"]
        pub fn sign_prehash(
            sk: &[u8; SECRET_KEY_LEN],
            message: &[u8],
            ctx: &[u8],
            ph: PreHash,
            rnd: &[u8; 32],
            sig: &mut [u8; SIGNATURE_LEN],
        ) -> bool {
            sign_prehash_with::<false>(sk, message, ctx, ph, rnd, sig)
        }

        /// [`sign_prehash`], allocating nothing, in every build: as
        /// [`sign_streamed`] is to [`sign`].
        #[must_use = "a false return means no signature was produced"]
        pub fn sign_prehash_streamed(
            sk: &[u8; SECRET_KEY_LEN],
            message: &[u8],
            ctx: &[u8],
            ph: PreHash,
            rnd: &[u8; 32],
            sig: &mut [u8; SIGNATURE_LEN],
        ) -> bool {
            sign_prehash_with::<true>(sk, message, ctx, ph, rnd, sig)
        }

        /// [`sign_prehash`] and [`sign_prehash_streamed`].
        fn sign_prehash_with<const STREAMED: bool>(
            sk: &[u8; SECRET_KEY_LEN],
            message: &[u8],
            ctx: &[u8],
            ph: PreHash,
            rnd: &[u8; 32],
            sig: &mut [u8; SIGNATURE_LEN],
        ) -> bool {
            let (digest, len) = ph.digest(message);
            sign_framed::<STREAMED>(
                sk,
                DOMAIN_PREHASH,
                &[ph.oid_der(), &digest[..len]],
                ctx,
                rnd,
                sig,
            )
        }

        /// The signing core, shared by both variants.
        ///
        /// `parts` is what follows the context in `M'`: the message for the pure
        /// variant, the hash OID and digest for the pre-hash one. Threading it through
        /// rather than duplicating the loop means the two variants cannot drift in
        /// anything except the framing, which is the only thing that should differ.
        ///
        /// The signing body runs out of line and the stack below this frame is
        /// scrubbed after it returns: the body's SHAKE and its secret-key
        /// expansion leave the deepest dead frames of a signature.
        fn sign_framed<const STREAMED: bool>(
            sk: &[u8; SECRET_KEY_LEN],
            domain: u8,
            parts: &[&[u8]],
            ctx: &[u8],
            rnd: &[u8; 32],
            sig: &mut [u8; SIGNATURE_LEN],
        ) -> bool {
            let ok = sign_framed_inner::<STREAMED>(sk, domain, parts, ctx, rnd, sig);
            #[cfg(feature = "std")]
            ic_core::stack_scrub::<{ crate::scheme::STACK_SCRUB }>();
            ok
        }

        /// [`sign_framed`] without the scrub. `inline(never)`, so that the scrub
        /// in `sign_framed` reaches its frame.
        #[inline(never)]
        fn sign_framed_inner<const STREAMED: bool>(
            sk: &[u8; SECRET_KEY_LEN],
            domain: u8,
            parts: &[&[u8]],
            ctx: &[u8],
            rnd: &[u8; 32],
            sig: &mut [u8; SIGNATURE_LEN],
        ) -> bool {
            if ic_core::module::in_error_state() {
                return false;
            }
            let (prefix, ok) = message_prefix(domain, ctx);
            if !ok {
                return false;
            }
            // The byte strings only; s1, s2 and t0 are decoded per use below.
            let mut k = SigningKey::EMPTY;
            sk_decode_into(sk, &mut k);

            let mut mu = [0u8; MU_LEN];
            let framed = Framed::new(&k.tr, &prefix, ctx, parts);
            h(framed.as_slice(), &mut mu);
            sign_mu_core::<STREAMED>(sk, &k, &mu, rnd, sig)
        }

        /// Sign a precomputed message representative `mu` (external mu).
        ///
        /// FIPS 204 Algorithm 7, ML-DSA.Sign_internal, from line 7 on: `mu` is
        /// line 6's `H(tr || M', 64)`, computed by whoever holds the message,
        /// which need not be the module holding `sk`. FIPS 204 section 6.2
        /// permits that split, and NIST's ACVP tests it as `externalMu`. Use
        /// [`mu`] to compute it for a pure signature; the signature then
        /// verifies with [`verify`] over the message, or [`verify_mu`] over
        /// the same `mu`.
        ///
        /// Nothing here can check that `mu` was formed from this key's `tr`
        /// and a framed message: a signer handed a `mu` signs it. Pass zeros
        /// as `rnd` for the deterministic variant. Returns `false` only if
        /// the module is in its error state, `s1` or `s2` in `sk` has a
        /// coefficient outside [-eta, eta], or the retry cap is reached.
        #[must_use = "a false return means no signature was produced"]
        pub fn sign_mu(
            sk: &[u8; SECRET_KEY_LEN],
            mu: &[u8; MU_LEN],
            rnd: &[u8; 32],
            sig: &mut [u8; SIGNATURE_LEN],
        ) -> bool {
            sign_mu_with::<false>(sk, mu, rnd, sig)
        }

        /// [`sign_mu`], allocating nothing, in every build: as
        /// [`sign_streamed`] is to [`sign`].
        #[must_use = "a false return means no signature was produced"]
        pub fn sign_mu_streamed(
            sk: &[u8; SECRET_KEY_LEN],
            mu: &[u8; MU_LEN],
            rnd: &[u8; 32],
            sig: &mut [u8; SIGNATURE_LEN],
        ) -> bool {
            sign_mu_with::<true>(sk, mu, rnd, sig)
        }

        /// [`sign_mu`] and [`sign_mu_streamed`], scrubbing below this frame
        /// as [`sign_framed`] does.
        fn sign_mu_with<const STREAMED: bool>(
            sk: &[u8; SECRET_KEY_LEN],
            mu: &[u8; MU_LEN],
            rnd: &[u8; 32],
            sig: &mut [u8; SIGNATURE_LEN],
        ) -> bool {
            let ok = sign_mu_inner::<STREAMED>(sk, mu, rnd, sig);
            #[cfg(feature = "std")]
            ic_core::stack_scrub::<{ crate::scheme::STACK_SCRUB }>();
            ok
        }

        /// [`sign_mu`] without the scrub, out of line for the same reason
        /// as [`sign_framed_inner`].
        #[inline(never)]
        fn sign_mu_inner<const STREAMED: bool>(
            sk: &[u8; SECRET_KEY_LEN],
            mu: &[u8; MU_LEN],
            rnd: &[u8; 32],
            sig: &mut [u8; SIGNATURE_LEN],
        ) -> bool {
            if ic_core::module::in_error_state() {
                return false;
            }
            let mut k = SigningKey::EMPTY;
            sk_decode_into(sk, &mut k);
            sign_mu_core::<STREAMED>(sk, &k, mu, rnd, sig)
        }

        /// Algorithm 7 from line 7: everything after `mu`. Shared by the
        /// framed signers and [`sign_mu`], so that they cannot differ in
        /// anything but how `mu` was formed. `STREAMED` as in "Where `A` is
        /// held".
        fn sign_mu_core<const STREAMED: bool>(
            sk: &[u8; SECRET_KEY_LEN],
            k: &SigningKey,
            mu: &[u8; MU_LEN],
            rnd: &[u8; 32],
            sig: &mut [u8; SIGNATURE_LEN],
        ) -> bool {
            // Intel's MCDT mitigation and a vector-register clear, for the
            // whole operation: see `crate::scheme::mcdt_and_wipe`.
            let _guards = crate::scheme::mcdt_and_wipe();
            let held = cfg!(feature = "std") && !STREAMED;
            // Held, the range is checked as the heap is built, on the
            // secrets it decodes anyway (`SignHeap::new`).
            if !held && !secrets_in_range(sk) {
                return false;
            }
            let mut rho_prime = [0u8; 64];
            h(&[&k.key, rnd, mu], &mut rho_prime);
            // Without `std` there is no held path to break out of.
            #[cfg_attr(not(feature = "std"), allow(unused_labels))]
            let signed = 'signed: {
                // Held, once per signature rather than once per attempt:
                // `A` sampled, and `s1` and `s2` decoded and transformed, on
                // the heap and wiped when `heap` drops. See "Where `A` is
                // held" and "What signing holds" above. A key refused by
                // `SignHeap::new` signs nothing.
                #[cfg(feature = "std")]
                if held {
                    break 'signed match SignHeap::new(&k.rho, sk) {
                        Some(mut heap) => {
                            let (a, secrets, z, w) = heap.parts(sk);
                            sign_attempts(&a, &secrets, &mut HeldMask(z), w, mu, &rho_prime, sig)
                        }
                        None => false,
                    };
                }
                let mut w = [Poly::ZERO; K];
                sign_attempts(
                    &StreamedMatrix(&k.rho),
                    &StreamedSecrets(sk),
                    &mut StreamedMask,
                    &mut w,
                    mu,
                    &rho_prime,
                    sig,
                )
            };
            rho_prime.zeroize();
            signed
        }

        /// The rejection loop of Algorithm 7, lines 10 to 32, over `A`, `s1`,
        /// `s2`, `t0` and `y` from wherever the build keeps them. `w` is `k`
        /// polynomials of the caller's: `w`, and from the rejection check on,
        /// `w - c*s2` in its place. It and `mask` are wiped on return.
        #[allow(clippy::too_many_arguments)]
        fn sign_attempts(
            a: &impl MatrixSource,
            secrets: &impl SecretSource,
            mask: &mut impl Mask,
            w: &mut [Poly],
            mu: &[u8; MU_LEN],
            rho_prime: &[u8; 64],
            sig: &mut [u8; SIGNATURE_LEN],
        ) -> bool {
            let mut w1_packed = [0u8; K * W1_LEN];
            let mut c_tilde = [0u8; C_TILDE_LEN];
            let mut hints: [HintRow; K] = [[0u8; N / 8]; K];

            let mut kappa = 0u16;
            let mut signed = false;
            for _ in 0..MAX_ATTEMPTS {
                // w = A*y, a column at a time. Every row's sum still runs over
                // s in order, exactly as a row-major product does.
                for acc in w.iter_mut() {
                    *acc = Poly::ZERO;
                }
                mask.draw(rho_prime, kappa);
                for s in 0..L {
                    let mut y_hat = mask.y_hat(rho_prime, kappa, s);
                    for (r, acc) in w.iter_mut().enumerate() {
                        a.mul_acc(acc, r, s, &y_hat);
                    }
                    y_hat.zeroize();
                }

                // w1 = HighBits(w), encoded as it is computed.
                let mut w1 = Poly::ZERO;
                for (acc, chunk) in w.iter_mut().zip(w1_packed.chunks_mut(W1_LEN)) {
                    // Reduced first, as FIPS 204's reference code does. The inverse
                    // transform's first lane sums all 256 inputs unreduced; `l` products
                    // each just under q can reach 256 * l * q, past i32, which with
                    // overflow checks on is a panic. Reducing changes no value mod q.
                    reduce_sum(acc);
                    acc.inv_ntt();
                    normalize_high(acc, &mut w1, GAMMA2);
                    simple_bit_pack(&w1, w1_bits(GAMMA2), chunk);
                }
                w1.zeroize();

                h(&[mu, &w1_packed], &mut c_tilde);
                let mut c = sample_in_ball(&c_tilde, TAU);
                c.ntt();

                // z = y + c*s1. A rejected z never leaves this function: it is
                // overwritten by the next attempt's y, and wiped at the end.
                // Every polynomial is checked, and the answer consulted only
                // once all are, so the timing says whether one failed and not
                // which (`Flags`).
                let mut flags = Flags::CLEAR;
                for i in 0..L {
                    let mut cs1 = secrets.c_s1(&c, i);
                    mask.form_z(rho_prime, kappa, i, &cs1, &mut flags);
                    cs1.zeroize();
                }

                // r0 = LowBits(w - c*s2)
                for (r, wi) in w.iter_mut().enumerate() {
                    let mut cs2 = secrets.c_s2(&c, r);
                    low_check(wi, &cs2, GAMMA2, GAMMA2 - BETA, &mut flags);
                    cs2.zeroize();
                }
                if flags.failed() {
                    kappa += L as u16;
                    continue;
                }

                // h = MakeHint(-c*t0, w - c*s2 + c*t0)
                let mut weight = 0usize;
                let mut ct0_flags = Flags::CLEAR;
                for (r, (row, base)) in hints.iter_mut().zip(w.iter()).enumerate() {
                    let mut shift = secrets.c_t0(&c, r);
                    let (bits, w) = hint_bits(&shift, base, GAMMA2, &mut ct0_flags);
                    *row = bits;
                    weight += w;
                    shift.zeroize();
                }
                if ct0_flags.failed() || weight > OMEGA {
                    kappa += L as u16;
                    continue;
                }

                // sigEncode, from the z that was checked.
                sig[..C_TILDE_LEN].copy_from_slice(&c_tilde);
                let mut at = C_TILDE_LEN;
                for i in 0..L {
                    let mut zi = mask.z(rho_prime, kappa, i, || secrets.c_s1(&c, i));
                    bit_pack(&zi, GAMMA1, z_bits(GAMMA1), &mut sig[at..at + Z_LEN]);
                    zi.zeroize();
                    at += Z_LEN;
                }
                kappa += L as u16;
                if !hint_pack_bits(&hints, OMEGA, &mut sig[at..at + OMEGA + K]) {
                    continue;
                }
                signed = true;
                break;
            }
            for p in w.iter_mut() {
                p.zeroize();
            }
            mask.wipe();
            signed
        }

        /// The signer b0dbcb4 left, holding the whole key decoded: the reference
        /// [`sign_framed`] is compared against. Unchanged apart from its names.
        #[cfg(test)]
        fn sign_framed_held(
            sk: &[u8; SECRET_KEY_LEN],
            domain: u8,
            parts: &[&[u8]],
            ctx: &[u8],
            rnd: &[u8; 32],
            sig: &mut [u8; SIGNATURE_LEN],
        ) -> bool {
            let (prefix, ok) = message_prefix(domain, ctx);
            if !ok {
                return false;
            }
            let mut k = sk_decode(sk);
            let mut mu = [0u8; 64];
            let framed = Framed::new(&k.tr, &prefix, ctx, parts);
            h(framed.as_slice(), &mut mu);
            let mut rho_prime = [0u8; 64];
            h(&[&k.key, rnd, &mu], &mut rho_prime);
            for p in k.s1.iter_mut().chain(k.s2.iter_mut()).chain(k.t0.iter_mut()) {
                p.ntt();
            }
            let (s1_hat, s2_hat, t0_hat) = (&k.s1, &k.s2, &k.t0);
            let mut w1_packed = [0u8; K * W1_LEN];
            let mut c_tilde = [0u8; C_TILDE_LEN];
            let mut w = [Poly::ZERO; K];
            let mut hints = [[false; N]; K];
            let mut kappa = 0u16;
            for _ in 0..MAX_ATTEMPTS {
                for acc in w.iter_mut() {
                    *acc = Poly::ZERO;
                }
                for s in 0..L {
                    let mut y_hat = expand_mask_poly(&rho_prime, kappa + s as u16, GAMMA1);
                    y_hat.ntt();
                    for (r, acc) in w.iter_mut().enumerate() {
                        *acc = acc.add(&a_entry(&k.rho, r, s).pointwise(&y_hat));
                    }
                }
                for (acc, chunk) in w.iter_mut().zip(w1_packed.chunks_mut(W1_LEN)) {
                    // Reduced first, as the live code and FIPS 204's reference do: the
                    // inverse transform's input bound is q - 1 in magnitude.
                    acc.reduce();
                    acc.inv_ntt();
                    acc.normalize();
                    let (w1, _) = decompose_poly(acc, GAMMA2);
                    simple_bit_pack(&w1, w1_bits(GAMMA2), chunk);
                }
                h(&[&mu, &w1_packed], &mut c_tilde);
                let mut c = sample_in_ball(&c_tilde, TAU);
                c.ntt();
                let mut too_big = false;
                for (i, s1) in s1_hat.iter().enumerate() {
                    let y = expand_mask_poly(&rho_prime, kappa + i as u16, GAMMA1);
                    let mut z = y.add(&scale(&c, s1));
                    z.reduce();
                    if z.exceeds(GAMMA1 - BETA) {
                        too_big = true;
                    }
                }
                for (wi, s2) in w.iter_mut().zip(s2_hat.iter()) {
                    *wi = wi.sub(&scale(&c, s2));
                    let (_, r0) = decompose_poly(wi, GAMMA2);
                    if r0.exceeds(GAMMA2 - BETA) {
                        too_big = true;
                    }
                }
                if too_big {
                    kappa += L as u16;
                    continue;
                }
                let mut weight = 0usize;
                let mut ct0_too_big = false;
                for ((slot, base), t0) in hints.iter_mut().zip(w.iter()).zip(t0_hat.iter()) {
                    let shift = scale(&c, t0);
                    let mut probe = shift;
                    probe.reduce();
                    if probe.exceeds(GAMMA2) {
                        ct0_too_big = true;
                    }
                    let mut negated = Poly::ZERO;
                    for (o, c) in negated.c.iter_mut().zip(shift.c.iter()) {
                        *o = -*c;
                    }
                    let target = base.add(&shift);
                    let (bits, w) = make_hint_poly(&negated, &target, GAMMA2);
                    *slot = bits;
                    weight += w;
                }
                if ct0_too_big || weight > OMEGA {
                    kappa += L as u16;
                    continue;
                }
                sig[..C_TILDE_LEN].copy_from_slice(&c_tilde);
                let mut at = C_TILDE_LEN;
                for (i, s1) in s1_hat.iter().enumerate() {
                    let y = expand_mask_poly(&rho_prime, kappa + i as u16, GAMMA1);
                    let mut z = y.add(&scale(&c, s1));
                    z.reduce();
                    z.reduce();
                    bit_pack(&z, GAMMA1, z_bits(GAMMA1), &mut sig[at..at + Z_LEN]);
                    at += Z_LEN;
                }
                kappa += L as u16;
                if !hint_pack(&hints, OMEGA, &mut sig[at..at + OMEGA + K]) {
                    continue;
                }
                return true;
            }
            false
        }

        /// Verify `sig` over `message` under `pk`.
        #[must_use = "this is the result of a cryptographic verification; discarding it accepts everything"]
        pub fn verify(
            pk: &[u8; PUBLIC_KEY_LEN],
            message: &[u8],
            ctx: &[u8],
            sig: &[u8; SIGNATURE_LEN],
        ) -> bool {
            verify_framed::<false>(pk, DOMAIN_PURE, &[message], ctx, sig)
        }

        /// [`verify`], allocating nothing, in every build.
        ///
        /// The same verdict, by the path a build without `std` takes: each
        /// entry of `A` is sampled where it is used. With `std` it is slower
        /// than [`verify`] (see
        /// [Allocation-free entry points](crate#allocation-free-entry-points));
        /// without `std` the two are the same function.
        #[must_use = "this is the result of a cryptographic verification; discarding it accepts everything"]
        pub fn verify_streamed(
            pk: &[u8; PUBLIC_KEY_LEN],
            message: &[u8],
            ctx: &[u8],
            sig: &[u8; SIGNATURE_LEN],
        ) -> bool {
            verify_framed::<true>(pk, DOMAIN_PURE, &[message], ctx, sig)
        }

        /// Verify a HashML-DSA signature.
        ///
        /// The pre-hash function is an input rather than something recovered from the
        /// signature, because the signature does not carry it. A verifier must already
        /// know which hash the signer used; the OID inside `M'` then binds the
        /// signature to that choice, so presenting the wrong one fails rather than
        /// silently accepting.
        #[must_use = "this is the result of a cryptographic verification; discarding it accepts everything"]
        pub fn verify_prehash(
            pk: &[u8; PUBLIC_KEY_LEN],
            message: &[u8],
            ctx: &[u8],
            ph: PreHash,
            sig: &[u8; SIGNATURE_LEN],
        ) -> bool {
            verify_prehash_with::<false>(pk, message, ctx, ph, sig)
        }

        /// [`verify_prehash`], allocating nothing, in every build: as
        /// [`verify_streamed`] is to [`verify`].
        #[must_use = "this is the result of a cryptographic verification; discarding it accepts everything"]
        pub fn verify_prehash_streamed(
            pk: &[u8; PUBLIC_KEY_LEN],
            message: &[u8],
            ctx: &[u8],
            ph: PreHash,
            sig: &[u8; SIGNATURE_LEN],
        ) -> bool {
            verify_prehash_with::<true>(pk, message, ctx, ph, sig)
        }

        /// [`verify_prehash`] and [`verify_prehash_streamed`].
        fn verify_prehash_with<const STREAMED: bool>(
            pk: &[u8; PUBLIC_KEY_LEN],
            message: &[u8],
            ctx: &[u8],
            ph: PreHash,
            sig: &[u8; SIGNATURE_LEN],
        ) -> bool {
            let (digest, len) = ph.digest(message);
            verify_framed::<STREAMED>(
                pk,
                DOMAIN_PREHASH,
                &[ph.oid_der(), &digest[..len]],
                ctx,
                sig,
            )
        }

        /// The verification core, shared by both variants.
        fn verify_framed<const STREAMED: bool>(
            pk: &[u8; PUBLIC_KEY_LEN],
            domain: u8,
            parts: &[&[u8]],
            ctx: &[u8],
            sig: &[u8; SIGNATURE_LEN],
        ) -> bool {
            if ic_core::module::in_error_state() {
                return false;
            }
            let (prefix, ok) = message_prefix(domain, ctx);
            if !ok {
                return false;
            }
            let mut tr = [0u8; 64];
            h(&[&pk[..]], &mut tr);
            let mut mu = [0u8; MU_LEN];
            let framed = Framed::new(&tr, &prefix, ctx, parts);
            h(framed.as_slice(), &mut mu);
            verify_mu_core::<STREAMED>(pk, &mu, sig)
        }

        /// Verify `sig` over a precomputed message representative `mu`
        /// (external mu): FIPS 204 Algorithm 8, ML-DSA.Verify_internal, with
        /// line 7's `mu` supplied. The counterpart of [`sign_mu`]; for a pure
        /// signature, [`mu`] computes it from the message.
        #[must_use = "this is the result of a cryptographic verification; discarding it accepts everything"]
        pub fn verify_mu(
            pk: &[u8; PUBLIC_KEY_LEN],
            mu: &[u8; MU_LEN],
            sig: &[u8; SIGNATURE_LEN],
        ) -> bool {
            if ic_core::module::in_error_state() {
                return false;
            }
            verify_mu_core::<false>(pk, mu, sig)
        }

        /// [`verify_mu`], allocating nothing, in every build: as
        /// [`verify_streamed`] is to [`verify`].
        #[must_use = "this is the result of a cryptographic verification; discarding it accepts everything"]
        pub fn verify_mu_streamed(
            pk: &[u8; PUBLIC_KEY_LEN],
            mu: &[u8; MU_LEN],
            sig: &[u8; SIGNATURE_LEN],
        ) -> bool {
            if ic_core::module::in_error_state() {
                return false;
            }
            verify_mu_core::<true>(pk, mu, sig)
        }

        /// The message representative of a pure signature, FIPS 204
        /// Algorithm 7 line 6 with Algorithm 2's framing:
        /// `mu = H(H(pk, 64) || 0 || |ctx| || ctx || message, 64)`.
        ///
        /// What a caller holding the message computes and hands to
        /// [`sign_mu`] or [`verify_mu`]. Returns `false`, with `out`
        /// untouched, if the module is in its error state or the context is
        /// longer than 255 bytes.
        #[must_use = "a false return means no mu was computed"]
        pub fn mu(
            pk: &[u8; PUBLIC_KEY_LEN],
            message: &[u8],
            ctx: &[u8],
            out: &mut [u8; MU_LEN],
        ) -> bool {
            if ic_core::module::in_error_state() {
                return false;
            }
            let (prefix, ok) = message_prefix(DOMAIN_PURE, ctx);
            if !ok {
                return false;
            }
            let mut tr = [0u8; 64];
            h(&[&pk[..]], &mut tr);
            let framed = Framed::new(&tr, &prefix, ctx, &[message]);
            h(framed.as_slice(), out);
            true
        }

        /// Owned matrix backing a [`PreparedVerifyingKey`]: pre-expanded on
        /// the heap with `std` (via [`PreparedVerifyingKey::new`]), or `rho`
        /// streamed entry by entry without allocating.
        #[derive(Clone)]
        enum PreparedMatrix {
            #[cfg(feature = "std")]
            Held(HeldMatrix),
            Streamed([u8; 32]),
        }

        impl MatrixSource for PreparedMatrix {
            fn mul_acc(&self, acc: &mut Poly, r: usize, s: usize, v: &Poly) {
                match self {
                    #[cfg(feature = "std")]
                    PreparedMatrix::Held(m) => m.mul_acc(acc, r, s, v),
                    PreparedMatrix::Streamed(rho) => StreamedMatrix(rho).mul_acc(acc, r, s, v),
                }
            }

            fn row_sum(&self, r: usize, v_hat: &[Poly]) -> Poly {
                match self {
                    #[cfg(feature = "std")]
                    PreparedMatrix::Held(m) => m.row_sum(r, v_hat),
                    PreparedMatrix::Streamed(rho) => StreamedMatrix(rho).row_sum(r, v_hat),
                }
            }
        }

        /// A verification key decoded and expanded once, for verifying many
        /// signatures under the same public key.
        ///
        /// [`verify`] takes the key as bytes, so every call repeats the work
        /// that depends only on the key: computing `tr = H(pk, 64)`, unpacking
        /// and transforming `t1 * 2^d`, and expanding the public matrix `A`
        /// from `rho`. This type performs that work once in [`Self::new`] and
        /// caches the result, so [`Self::verify`], [`Self::verify_prehash`],
        /// [`Self::verify_mu`] and [`Self::mu`] perform only the per-signature
        /// work and allocate nothing.
        ///
        /// With `std`, [`Self::new`] pre-expands `A` in NTT form on the heap;
        /// without `std`, or through [`Self::new_streamed`], it stores `rho`
        /// alongside `tr` and `NTT(t1 * 2^d)` and streams `A` without
        /// allocating. Every verdict is identical to the unprepared functions.
        #[derive(Clone)]
        pub struct PreparedVerifyingKey {
            /// `H(pk, 64)`.
            tr: [u8; 64],
            /// `NTT(t1 * 2^d)` for each row `0..K`.
            t1_hat: [Poly; K],
            /// Expanded `A` (with `std`, via [`Self::new`]) or `rho` (streamed).
            a: PreparedMatrix,
        }

        impl core::fmt::Debug for PreparedVerifyingKey {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_struct("PreparedVerifyingKey")
                    .finish_non_exhaustive()
            }
        }

        impl PreparedVerifyingKey {
            /// Decode and expand `pk` once for repeated verification.
            ///
            /// With `std`, pre-expands the public matrix `A` in NTT form on
            /// the heap alongside `tr = H(pk, 64)` and `NTT(t1 * 2^d)`.
            /// Without `std`, caches `tr` and `NTT(t1 * 2^d)` and streams `A`
            /// without allocating. Refuses with `ModuleErrorState` once the
            /// module has failed.
            pub fn new(pk: &[u8; PUBLIC_KEY_LEN]) -> ic_core::Result<Self> {
                ic_core::module::operational()?;
                Ok(Self::build::<false>(pk))
            }

            /// [`Self::new`], allocating nothing in every build.
            ///
            /// Caches `tr = H(pk, 64)` and `NTT(t1 * 2^d)` and streams `A`
            /// from `rho` on each verification, matching the `no_std` layout.
            /// Refuses with `ModuleErrorState` once the module has failed.
            pub fn new_streamed(pk: &[u8; PUBLIC_KEY_LEN]) -> ic_core::Result<Self> {
                ic_core::module::operational()?;
                Ok(Self::build::<true>(pk))
            }

            fn build<const STREAMED: bool>(pk: &[u8; PUBLIC_KEY_LEN]) -> Self {
                let mut tr = [0u8; 64];
                h(&[&pk[..]], &mut tr);
                let mut rho = [0u8; 32];
                rho.copy_from_slice(&pk[..32]);
                let mut t1_hat = [Poly::ZERO; K];
                for (r, p) in t1_hat.iter_mut().enumerate() {
                    simple_bit_unpack(&pk[32 + r * T1_LEN..][..T1_LEN], T1_BITS, p);
                    for coeff in p.c.iter_mut() {
                        *coeff <<= D;
                    }
                    p.ntt();
                }
                #[cfg(feature = "std")]
                let a = if !STREAMED {
                    PreparedMatrix::Held(HeldMatrix::new(&rho))
                } else {
                    PreparedMatrix::Streamed(rho)
                };
                #[cfg(not(feature = "std"))]
                let a = {
                    let _ = STREAMED;
                    PreparedMatrix::Streamed(rho)
                };
                Self { tr, t1_hat, a }
            }

            /// The cached public-key hash `tr = H(pk, 64)`.
            #[inline]
            pub fn tr(&self) -> &[u8; 64] {
                &self.tr
            }

            /// Verify `sig` over `message` under this prepared key.
            ///
            /// Allocates nothing and returns the same verdict as [`verify`].
            #[must_use = "this is the result of a cryptographic verification; discarding it accepts everything"]
            pub fn verify(
                &self,
                message: &[u8],
                ctx: &[u8],
                sig: &[u8; SIGNATURE_LEN],
            ) -> bool {
                self.verify_framed(DOMAIN_PURE, &[message], ctx, sig)
            }

            /// Verify a HashML-DSA signature under this prepared key.
            ///
            /// Allocates nothing and returns the same verdict as
            /// [`verify_prehash`].
            #[must_use = "this is the result of a cryptographic verification; discarding it accepts everything"]
            pub fn verify_prehash(
                &self,
                message: &[u8],
                ctx: &[u8],
                ph: PreHash,
                sig: &[u8; SIGNATURE_LEN],
            ) -> bool {
                let (digest, len) = ph.digest(message);
                self.verify_framed(
                    DOMAIN_PREHASH,
                    &[ph.oid_der(), &digest[..len]],
                    ctx,
                    sig,
                )
            }

            /// Verify `sig` over a precomputed message representative `mu`
            /// (external mu) under this prepared key.
            ///
            /// Allocates nothing and returns the same verdict as
            /// [`verify_mu`].
            #[must_use = "this is the result of a cryptographic verification; discarding it accepts everything"]
            pub fn verify_mu(&self, mu: &[u8; MU_LEN], sig: &[u8; SIGNATURE_LEN]) -> bool {
                if ic_core::module::in_error_state() {
                    return false;
                }
                verify_mu_with(mu, sig, |c, z, hints| {
                    w1_encoded_rows(&self.a, c, z, hints, |c_hat, r| {
                        c_hat.pointwise(&self.t1_hat[r])
                    })
                })
            }

            /// Compute the pure-signature message representative `mu` using
            /// the cached `tr = H(pk, 64)`.
            ///
            /// Allocates nothing and produces the same bytes as [`mu`].
            /// Returns `false`, with `out` untouched, if the module is in its
            /// error state or `ctx` is longer than 255 bytes.
            #[must_use = "a false return means no mu was computed"]
            pub fn mu(&self, message: &[u8], ctx: &[u8], out: &mut [u8; MU_LEN]) -> bool {
                if ic_core::module::in_error_state() {
                    return false;
                }
                let (prefix, ok) = message_prefix(DOMAIN_PURE, ctx);
                if !ok {
                    return false;
                }
                let framed = Framed::new(&self.tr, &prefix, ctx, &[message]);
                h(framed.as_slice(), out);
                true
            }

            #[cfg(test)]
            fn w1_encoded(
                &self,
                c_tilde: &[u8; C_TILDE_LEN],
                z: &mut [Poly; L],
                hints: &[HintRow; K],
            ) -> [u8; K * W1_LEN] {
                let mut c = sample_in_ball(c_tilde, TAU);
                c.ntt();
                w1_encoded_rows(&self.a, &c, z, hints, |c_hat, r| {
                    c_hat.pointwise(&self.t1_hat[r])
                })
            }

            fn verify_framed(
                &self,
                domain: u8,
                parts: &[&[u8]],
                ctx: &[u8],
                sig: &[u8; SIGNATURE_LEN],
            ) -> bool {
                if ic_core::module::in_error_state() {
                    return false;
                }
                let (prefix, ok) = message_prefix(domain, ctx);
                if !ok {
                    return false;
                }
                let mut mu = [0u8; MU_LEN];
                let framed = Framed::new(&self.tr, &prefix, ctx, parts);
                h(framed.as_slice(), &mut mu);
                self.verify_mu(&mu, sig)
            }
        }

        /// A signing key decoded and expanded once, for producing many
        /// signatures under the same secret key.
        ///
        /// [`sign`] takes the key as bytes, so every call repeats the work
        /// that depends only on the key: validating and unpacking `s1`, `s2`
        /// and `t0`, transforming them into the NTT domain, and expanding the
        /// public matrix `A` from `rho`. This type performs that work once in
        /// [`Self::new`] and caches the result, so [`Self::sign`],
        /// [`Self::sign_deterministic`], [`Self::sign_prehash`] and
        /// [`Self::sign_mu`] perform only the per-signature work and allocate
        /// nothing.
        ///
        /// With `std`, [`Self::new`] pre-expands `A` in NTT form on the heap;
        /// without `std`, or through [`Self::new_streamed`], it stores `rho`
        /// alongside `K`, `tr`, `NTT(s1)`, `NTT(s2)` and `NTT(t0)` and streams
        /// `A` without allocating. Every signature is identical, byte for byte,
        /// to the unprepared functions.
        ///
        /// # Secret material
        ///
        /// Holds `K`, `tr`, `NTT(s1)`, `NTT(s2)` and `NTT(t0)`, and wipes all
        /// of them on drop and on every error path. Implements neither `Clone`
        /// nor `Copy`, and its `Debug` output is redacted. With `std`,
        /// [`Self::new`], [`Self::new_streamed`] and every signing method
        /// scrub the stack below the caller on return (`ic_core::stack_scrub`).
        pub struct PreparedSigningKey {
            /// Secret PRF seed `K` (32 bytes). Secret.
            key: [u8; 32],
            /// Public-key hash `tr = H(pk, 64)`, wiped on drop alongside `K`.
            tr: [u8; 64],
            /// `NTT(s1)` for each column `0..L`. Secret.
            s1_hat: [Poly; L],
            /// `NTT(s2)` for each row `0..K`. Secret.
            s2_hat: [Poly; K],
            /// `NTT(t0)` for each row `0..K`. Secret.
            t0_hat: [Poly; K],
            /// Expanded `A` (with `std`, via [`Self::new`]) or `rho` (streamed). Public.
            a: PreparedMatrix,
        }

        impl PreparedSigningKey {
            /// Wipes every secret field held by this prepared key.
            ///
            /// `a` is derived solely from the public seed `rho` and is left
            /// untouched, matching [`SigningKey::drop`] and [`SignHeap::wipe`].
            fn wipe(&mut self) {
                self.key.zeroize();
                self.tr.zeroize();
                for p in self.s1_hat.iter_mut() {
                    p.zeroize();
                }
                for p in self.s2_hat.iter_mut() {
                    p.zeroize();
                }
                for p in self.t0_hat.iter_mut() {
                    p.zeroize();
                }
            }
        }

        impl Drop for PreparedSigningKey {
            fn drop(&mut self) {
                self.wipe();
            }
        }

        impl core::fmt::Debug for PreparedSigningKey {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_struct("PreparedSigningKey")
                    .finish_non_exhaustive()
            }
        }

        impl SecretSource for PreparedSigningKey {
            fn c_s1(&self, c_hat: &Poly, i: usize) -> Poly {
                scale(c_hat, &self.s1_hat[i])
            }
            fn c_s2(&self, c_hat: &Poly, i: usize) -> Poly {
                scale(c_hat, &self.s2_hat[i])
            }
            fn c_t0(&self, c_hat: &Poly, i: usize) -> Poly {
                scale(c_hat, &self.t0_hat[i])
            }
        }

        impl PreparedSigningKey {
            /// Validate, decode and expand `sk` once for repeated signing.
            ///
            /// With `std`, pre-expands the public matrix `A` in NTT form on
            /// the heap alongside `K`, `tr`, `NTT(s1)`, `NTT(s2)` and
            /// `NTT(t0)`. Without `std`, caches `K`, `tr`, `NTT(s1)`,
            /// `NTT(s2)` and `NTT(t0)` and streams `A` without allocating.
            ///
            /// Refuses with:
            /// - `ModuleErrorState` once the module has failed;
            /// - `InvalidLength` if `sk.len() != SECRET_KEY_LEN`;
            /// - `MalformedEncoding` if any coefficient of `s1` or `s2` lies
            ///   outside `[-ETA, ETA]` (checked in constant time; any
            ///   partially decoded secrets are wiped before returning).
            pub fn new(sk: &[u8]) -> ic_core::Result<Self> {
                ic_core::module::operational()?;
                let sk: &[u8; SECRET_KEY_LEN] = sk
                    .try_into()
                    .map_err(|_| ic_core::err!(InvalidLength, "ML-DSA signing key length"))?;
                // Clear vector registers last (after `_scrub` and any return-slot
                // handling) so `new` always leaves zero residue in xmm/ymm/zmm.
                let _wipe = ic_core::vregs::Wipe::new();
                // Scrub below this frame after the key has been written into
                // the caller's return slot, matching ML-KEM's
                // `PreparedDecapsulationKey::new`.
                #[cfg(feature = "std")]
                let _scrub = $crate::scheme::ScrubOnDrop::<{ $crate::scheme::STACK_SCRUB }>;
                Self::build_inner::<false>(sk)
            }

            /// [`Self::new`], allocating nothing in every build.
            ///
            /// Caches `K`, `tr`, `NTT(s1)`, `NTT(s2)` and `NTT(t0)` and
            /// streams `A` from `rho` on each signature, matching the `no_std`
            /// layout. Applies the same module-state, length and coefficient
            /// range checks as [`Self::new`].
            pub fn new_streamed(sk: &[u8]) -> ic_core::Result<Self> {
                ic_core::module::operational()?;
                let sk: &[u8; SECRET_KEY_LEN] = sk
                    .try_into()
                    .map_err(|_| ic_core::err!(InvalidLength, "ML-DSA signing key length"))?;
                let _wipe = ic_core::vregs::Wipe::new();
                #[cfg(feature = "std")]
                let _scrub = $crate::scheme::ScrubOnDrop::<{ $crate::scheme::STACK_SCRUB }>;
                Self::build_inner::<true>(sk)
            }

            /// [`Self::new`] and [`Self::new_streamed`] after the module-state
            /// and length checks. `inline(never)` so the scrub guard in the
            /// outer constructor reaches this frame.
            #[inline(never)]
            fn build_inner<const STREAMED: bool>(
                sk: &[u8; SECRET_KEY_LEN],
            ) -> ic_core::Result<Self> {
                let _guards = $crate::scheme::mcdt_and_wipe();
                let mut slot = ic_core::WipedSlot::<Self>::new();
                let mut rho = [0u8; 32];
                rho.copy_from_slice(&sk[..32]);
                let key = slot.slot().insert(Self {
                    key: [0u8; 32],
                    tr: [0u8; 64],
                    s1_hat: [Poly::ZERO; L],
                    s2_hat: [Poly::ZERO; K],
                    t0_hat: [Poly::ZERO; K],
                    a: PreparedMatrix::Streamed(rho),
                });

                // Decode `s1` and `s2` and check every coefficient lies in
                // [-ETA, ETA] in constant time before transforming `t0` or
                // allocating `A`. A field `x` decodes to `ETA - x`, so
                // `x > 2 * ETA` gives `c + ETA < 0`; on refusal `slot` drops
                // and wipes every decoded polynomial.
                let mut over = 0i32;
                for (p, chunk) in key
                    .s1_hat
                    .iter_mut()
                    .zip(sk[SK_S1_AT..SK_S2_AT].chunks(S_LEN))
                {
                    bit_unpack(chunk, ETA, ETA_BITS, p);
                    for &c in p.c.iter() {
                        over |= c + ETA;
                    }
                    p.ntt();
                }
                for (p, chunk) in key
                    .s2_hat
                    .iter_mut()
                    .zip(sk[SK_S2_AT..SK_T0_AT].chunks(S_LEN))
                {
                    bit_unpack(chunk, ETA, ETA_BITS, p);
                    for &c in p.c.iter() {
                        over |= c + ETA;
                    }
                    p.ntt();
                }
                if over < 0 {
                    return Err(ic_core::err!(
                        MalformedEncoding,
                        "ML-DSA signing key secret coefficient out of range"
                    ));
                }

                for (p, chunk) in key
                    .t0_hat
                    .iter_mut()
                    .zip(sk[SK_T0_AT..].chunks(T0_LEN))
                {
                    bit_unpack(chunk, 1 << (D - 1), T0_BITS, p);
                    p.ntt();
                }
                key.key.copy_from_slice(&sk[32..64]);
                key.tr.copy_from_slice(&sk[64..128]);

                #[cfg(feature = "std")]
                if !STREAMED {
                    key.a = PreparedMatrix::Held(HeldMatrix::new(&rho));
                }
                #[cfg(not(feature = "std"))]
                let _ = STREAMED;

                match slot.take() {
                    Some(prepared) => Ok(prepared),
                    None => Err(ic_core::err!(Internal, "prepared signing key slot")),
                }
            }

            /// The cached public-key hash `tr = H(pk, 64)`.
            #[inline]
            pub fn tr(&self) -> &[u8; 64] {
                &self.tr
            }

            /// Sign `message` under this prepared key with hedging randomness
            /// `rnd`, writing the `SIGNATURE_LEN`-byte signature into `sig`.
            ///
            /// Allocates nothing and produces the exact same bytes as
            /// [`sign`]. Pass zeros for `rnd` for deterministic signing (or
            /// call [`Self::sign_deterministic`]).
            pub fn sign(
                &self,
                message: &[u8],
                ctx: &[u8],
                rnd: &[u8; 32],
                sig: &mut [u8],
            ) -> ic_core::Result<()> {
                self.sign_framed(DOMAIN_PURE, &[message], ctx, rnd, sig)
            }

            /// Deterministic signing under this prepared key: [`Self::sign`]
            /// with zero hedging randomness.
            ///
            /// Allocates nothing and produces the exact same bytes as
            /// [`sign_deterministic`].
            pub fn sign_deterministic(
                &self,
                message: &[u8],
                ctx: &[u8],
                sig: &mut [u8],
            ) -> ic_core::Result<()> {
                self.sign(message, ctx, &[0u8; 32], sig)
            }

            /// Sign under HashML-DSA using this prepared key.
            ///
            /// Allocates nothing and produces the exact same bytes as
            /// [`sign_prehash`].
            pub fn sign_prehash(
                &self,
                message: &[u8],
                ctx: &[u8],
                ph: PreHash,
                rnd: &[u8; 32],
                sig: &mut [u8],
            ) -> ic_core::Result<()> {
                ic_core::module::operational()?;
                let sig: &mut [u8; SIGNATURE_LEN] = sig
                    .try_into()
                    .map_err(|_| ic_core::err!(InvalidLength, "ML-DSA signature length"))?;
                if ctx.len() > 255 {
                    return Err(ic_core::err!(
                        InvalidParameter,
                        "ML-DSA context exceeds 255 bytes"
                    ));
                }
                let (digest, len) = ph.digest(message);
                self.sign_framed_checked(
                    DOMAIN_PREHASH,
                    &[ph.oid_der(), &digest[..len]],
                    ctx,
                    rnd,
                    sig,
                )
            }

            /// Sign a precomputed message representative `mu` (external mu)
            /// under this prepared key.
            ///
            /// Allocates nothing and produces the exact same bytes as
            /// [`sign_mu`].
            pub fn sign_mu(
                &self,
                mu: &[u8; MU_LEN],
                rnd: &[u8; 32],
                sig: &mut [u8],
            ) -> ic_core::Result<()> {
                ic_core::module::operational()?;
                let sig: &mut [u8; SIGNATURE_LEN] = sig
                    .try_into()
                    .map_err(|_| ic_core::err!(InvalidLength, "ML-DSA signature length"))?;
                let ok = self.sign_mu_inner(mu, rnd, sig);
                #[cfg(feature = "std")]
                ic_core::stack_scrub::<{ $crate::scheme::STACK_SCRUB }>();
                if ok {
                    Ok(())
                } else {
                    Err(ic_core::err!(Internal, "ML-DSA signing retry limit reached"))
                }
            }

            fn sign_framed(
                &self,
                domain: u8,
                parts: &[&[u8]],
                ctx: &[u8],
                rnd: &[u8; 32],
                sig: &mut [u8],
            ) -> ic_core::Result<()> {
                ic_core::module::operational()?;
                let sig: &mut [u8; SIGNATURE_LEN] = sig
                    .try_into()
                    .map_err(|_| ic_core::err!(InvalidLength, "ML-DSA signature length"))?;
                if ctx.len() > 255 {
                    return Err(ic_core::err!(
                        InvalidParameter,
                        "ML-DSA context exceeds 255 bytes"
                    ));
                }
                self.sign_framed_checked(domain, parts, ctx, rnd, sig)
            }

            fn sign_framed_checked(
                &self,
                domain: u8,
                parts: &[&[u8]],
                ctx: &[u8],
                rnd: &[u8; 32],
                sig: &mut [u8; SIGNATURE_LEN],
            ) -> ic_core::Result<()> {
                let ok = self.sign_framed_inner(domain, parts, ctx, rnd, sig);
                #[cfg(feature = "std")]
                ic_core::stack_scrub::<{ $crate::scheme::STACK_SCRUB }>();
                if ok {
                    Ok(())
                } else {
                    Err(ic_core::err!(Internal, "ML-DSA signing retry limit reached"))
                }
            }

            #[inline(never)]
            fn sign_framed_inner(
                &self,
                domain: u8,
                parts: &[&[u8]],
                ctx: &[u8],
                rnd: &[u8; 32],
                sig: &mut [u8; SIGNATURE_LEN],
            ) -> bool {
                let (prefix, ok) = message_prefix(domain, ctx);
                if !ok {
                    return false;
                }
                let mut mu = [0u8; MU_LEN];
                let framed = Framed::new(&self.tr, &prefix, ctx, parts);
                h(framed.as_slice(), &mut mu);
                self.sign_mu_core(&mu, rnd, sig)
            }

            #[inline(never)]
            fn sign_mu_inner(
                &self,
                mu: &[u8; MU_LEN],
                rnd: &[u8; 32],
                sig: &mut [u8; SIGNATURE_LEN],
            ) -> bool {
                self.sign_mu_core(mu, rnd, sig)
            }

            fn sign_mu_core(
                &self,
                mu: &[u8; MU_LEN],
                rnd: &[u8; 32],
                sig: &mut [u8; SIGNATURE_LEN],
            ) -> bool {
                let _guards = $crate::scheme::mcdt_and_wipe();
                let mut rho_prime = [0u8; 64];
                h(&[&self.key, rnd, mu], &mut rho_prime);
                let mut w = [Poly::ZERO; K];
                #[cfg(feature = "std")]
                let signed = {
                    // With `std`, holding `z: [Poly; L]` alongside `w: [Poly; K]`
                    // on the stack uses 8-15 KiB (well inside `STACK_SCRUB`),
                    // enables 4/8-way SIMD `expand_mask`, and makes zero heap
                    // allocations per signature. `sign_attempts` wipes both `w`
                    // and `z` before returning.
                    let mut z = [Poly::ZERO; L];
                    match &self.a {
                        PreparedMatrix::Held(a) => {
                            sign_attempts(a, self, &mut HeldMask(&mut z), &mut w, mu, &rho_prime, sig)
                        }
                        PreparedMatrix::Streamed(rho) => sign_attempts(
                            &StreamedMatrix(rho),
                            self,
                            &mut HeldMask(&mut z),
                            &mut w,
                            mu,
                            &rho_prime,
                            sig,
                        ),
                    }
                };
                #[cfg(not(feature = "std"))]
                let signed = match &self.a {
                    PreparedMatrix::Streamed(rho) => sign_attempts(
                        &StreamedMatrix(rho),
                        self,
                        &mut StreamedMask,
                        &mut w,
                        mu,
                        &rho_prime,
                        sig,
                    ),
                };
                rho_prime.zeroize();
                signed
            }
        }

        /// Algorithm 8 from line 1 with `mu` given: the framed verifiers and
        /// [`verify_mu`] share it. `STREAMED` as in "Where `A` is held".
        fn verify_mu_core<const STREAMED: bool>(
            pk: &[u8; PUBLIC_KEY_LEN],
            mu: &[u8; MU_LEN],
            sig: &[u8; SIGNATURE_LEN],
        ) -> bool {
            verify_mu_with(mu, sig, |c, z, hints| {
                let mut rho = [0u8; 32];
                rho.copy_from_slice(&pk[..32]);
                let a = matrix::<STREAMED>(&rho);
                w1_encoded_rows(&a, c, z, hints, |c_hat, r| {
                    let mut t1 = Poly::ZERO;
                    simple_bit_unpack(&pk[32 + r * T1_LEN..][..T1_LEN], T1_BITS, &mut t1);
                    for coeff in t1.c.iter_mut() {
                        *coeff <<= D;
                    }
                    t1.ntt();
                    c_hat.pointwise(&t1)
                })
            })
        }

        /// Shared Algorithm 8 signature decoding, bound check, `w1Encode`
        /// delegation, and constant-time challenge comparison for both the
        /// unprepared entry points and [`PreparedVerifyingKey`].
        fn verify_mu_with(
            mu: &[u8; MU_LEN],
            sig: &[u8; SIGNATURE_LEN],
            encode_w1: impl FnOnce(&Poly, &mut [Poly; L], &[HintRow; K]) -> [u8; K * W1_LEN],
        ) -> bool {
            // sigDecode, with every rejection the encoding allows.
            let mut c_tilde = [0u8; C_TILDE_LEN];
            c_tilde.copy_from_slice(&sig[..C_TILDE_LEN]);
            let mut at = C_TILDE_LEN;
            let mut z = [Poly::ZERO; L];
            for p in z.iter_mut() {
                bit_unpack(&sig[at..at + Z_LEN], GAMMA1, z_bits(GAMMA1), p);
                at += Z_LEN;
            }
            let mut hints: [HintRow; K] = [[0u8; N / 8]; K];
            if !hint_unpack_bits(&sig[at..at + OMEGA + K], OMEGA, &mut hints) {
                return false;
            }

            // Checked before any expensive work, and before the hash
            // comparison, because it is cheap and rejects malformed input.
            if !z_within_bound(&z) {
                return false;
            }

            let mut c = sample_in_ball(&c_tilde, TAU);
            c.ntt();
            let w1_packed = encode_w1(&c, &mut z, &hints);

            let mut expected = [0u8; C_TILDE_LEN];
            h(&[mu, &w1_packed], &mut expected);

            // The comparison is over a public digest, but constant time costs nothing
            // here and removes the question.
            let mut diff = 0u8;
            for (a, b) in expected.iter().zip(c_tilde.iter()) {
                diff |= a ^ b;
            }
            diff == 0
        }

        /// Algorithm 8 line 13's first test, `||z||inf < gamma1 - beta`, for
        /// a decoded `z`: false if any coefficient's magnitude reaches the
        /// bound, on either side.
        ///
        /// BitUnpack gives `gamma1 - v` for `v < 2 * gamma1`, so every
        /// coefficient is already in [-gamma1 + 1, gamma1], where `reduce32`
        /// changes nothing (it subtracts a multiple of q only from 2^22 up),
        /// and none is reduced here.
        fn z_within_bound(z: &[Poly; L]) -> bool {
            z.iter().all(|p| !p.exceeds(GAMMA1 - BETA))
        }

        #[cfg(test)]
        fn w1_encoded<const STREAMED: bool>(
            pk: &[u8; PUBLIC_KEY_LEN],
            c_tilde: &[u8; C_TILDE_LEN],
            z: &mut [Poly; L],
            hints: &[HintRow; K],
        ) -> [u8; K * W1_LEN] {
            let mut rho = [0u8; 32];
            rho.copy_from_slice(&pk[..32]);
            let mut c = sample_in_ball(c_tilde, TAU);
            c.ntt();
            let a = matrix::<STREAMED>(&rho);
            w1_encoded_rows(&a, &c, z, hints, |c_hat, r| {
                let mut t1 = Poly::ZERO;
                simple_bit_unpack(&pk[32 + r * T1_LEN..][..T1_LEN], T1_BITS, &mut t1);
                for coeff in t1.c.iter_mut() {
                    *coeff <<= D;
                }
                t1.ntt();
                c_hat.pointwise(&t1)
            })
        }

        /// Algorithm 8 lines 9 and 10, then `w1Encode`, for a decoded
        /// signature whose `z` passed its bound: `UseHint(h, A*z - c*t1*2^d)`,
        /// packed. `z` is left transformed.
        ///
        /// A row at a time: row r needs only row r of `A`, `c * NTT(t1[r] * 2^d)`
        /// (supplied by `ct1`), and `h[r]`. `c * t1` is subtracted in the
        /// transform domain, where both terms carry the same Montgomery factor,
        /// so each row takes one inverse transform rather than one for each
        /// term. `UseHint` is `HighBits` wherever the hint is clear, so the
        /// row's high bits come from [`normalize_high`], signing's kernel, and
        /// only the set hints, at most `omega` over all rows, go through
        /// [`use_hint`] one at a time. Everything here is public: the key, the
        /// signature and what they give.
        fn w1_encoded_rows(
            a: &impl MatrixSource,
            c: &Poly,
            z: &mut [Poly; L],
            hints: &[HintRow; K],
            mut ct1: impl FnMut(&Poly, usize) -> Poly,
        ) -> [u8; K * W1_LEN] {
            for p in z.iter_mut() {
                p.ntt();
            }
            let mut w1_packed = [0u8; K * W1_LEN];
            for (r, (hint, chunk)) in hints.iter().zip(w1_packed.chunks_mut(W1_LEN)).enumerate() {
                // The reduced sum is below q in magnitude and the product
                // too, so the difference is well inside what `reduce_sum`
                // takes, and its output is what the inverse takes.
                let mut w = a.row_sum(r, &z[..]);
                w.sub_assign(&ct1(c, r));
                reduce_sum(&mut w);
                w.inv_ntt();
                let mut w1 = Poly::ZERO;
                normalize_high(&mut w, &mut w1, GAMMA2);
                for (at, &byte) in hint.iter().enumerate() {
                    let mut bits = byte;
                    while bits != 0 {
                        let j = 8 * at + bits.trailing_zeros() as usize;
                        w1.c[j] = use_hint(true, w.c[j], GAMMA2);
                        bits &= bits - 1;
                    }
                }
                simple_bit_pack(&w1, w1_bits(GAMMA2), chunk);
            }
            w1_packed
        }

        /// The verifier b0dbcb4 left: the reference [`verify_framed`] is
        /// compared against. Unchanged apart from its name.
        #[cfg(test)]
        fn verify_framed_held(
            pk: &[u8; PUBLIC_KEY_LEN],
            domain: u8,
            parts: &[&[u8]],
            ctx: &[u8],
            sig: &[u8; SIGNATURE_LEN],
        ) -> bool {
            let (prefix, ok) = message_prefix(domain, ctx);
            if !ok {
                return false;
            }
            let mut rho = [0u8; 32];
            rho.copy_from_slice(&pk[..32]);
            let mut c_tilde = [0u8; C_TILDE_LEN];
            c_tilde.copy_from_slice(&sig[..C_TILDE_LEN]);
            let mut at = C_TILDE_LEN;
            let mut z = [Poly::ZERO; L];
            for p in z.iter_mut() {
                bit_unpack(&sig[at..at + Z_LEN], GAMMA1, z_bits(GAMMA1), p);
                at += Z_LEN;
            }
            let mut hints = [[false; N]; K];
            if !hint_unpack(&sig[at..at + OMEGA + K], OMEGA, &mut hints) {
                return false;
            }
            for p in z.iter_mut() {
                p.reduce();
                if p.exceeds(GAMMA1 - BETA) {
                    return false;
                }
            }
            let mut tr = [0u8; 64];
            h(&[&pk[..]], &mut tr);
            let mut mu = [0u8; 64];
            let framed = Framed::new(&tr, &prefix, ctx, parts);
            h(framed.as_slice(), &mut mu);
            let mut c = sample_in_ball(&c_tilde, TAU);
            c.ntt();
            for p in z.iter_mut() {
                p.ntt();
            }
            let mut w1_packed = [0u8; K * W1_LEN];
            for (r, (hint, chunk)) in hints.iter().zip(w1_packed.chunks_mut(W1_LEN)).enumerate() {
                let mut t1 = Poly::ZERO;
                simple_bit_unpack(&pk[32 + r * T1_LEN..][..T1_LEN], T1_BITS, &mut t1);
                for coeff in t1.c.iter_mut() {
                    *coeff <<= D;
                }
                t1.ntt();
                let mut acc = Poly::ZERO;
                for (s, v) in z.iter().enumerate() {
                    acc = acc.add(&a_entry(&rho, r, s).pointwise(v));
                }
                // Reduced first, as the live code and FIPS 204's reference do: the
                // inverse transform's input bound is q - 1 in magnitude.
                acc.reduce();
                acc.inv_ntt();
                let mut w_approx = acc.sub(&scale(&c, &t1));
                w_approx.normalize();
                let w1 = use_hint_poly(hint, &w_approx, GAMMA2);
                simple_bit_pack(&w1, w1_bits(GAMMA2), chunk);
            }
            let mut expected = [0u8; C_TILDE_LEN];
            h(&[&mu, &w1_packed], &mut expected);
            let mut diff = 0u8;
            for (a, b) in expected.iter().zip(c_tilde.iter()) {
                diff |= a ^ b;
            }
            diff == 0
        }

        /// Deterministic signing: the hedged path with zero randomness.
        #[must_use = "a false return means no signature was produced"]
        pub fn sign_deterministic(
            sk: &[u8; SECRET_KEY_LEN],
            message: &[u8],
            ctx: &[u8],
            sig: &mut [u8; SIGNATURE_LEN],
        ) -> bool {
            sign(sk, message, ctx, &[0u8; 32], sig)
        }

        /// [`sign_deterministic`], allocating nothing, in every build: as
        /// [`sign_streamed`] is to [`sign`].
        #[must_use = "a false return means no signature was produced"]
        pub fn sign_deterministic_streamed(
            sk: &[u8; SECRET_KEY_LEN],
            message: &[u8],
            ctx: &[u8],
            sig: &mut [u8; SIGNATURE_LEN],
        ) -> bool {
            sign_streamed(sk, message, ctx, &[0u8; 32], sig)
        }
    };
}
pub(crate) use ml_dsa;
