//! RFC 7748 X448 key agreement.
//!
//! The Diffie-Hellman function on Curve448, on the field Ed448 already uses
//! (GF(2^448 - 2^224 - 1), see [`crate::ed448`]): there is one implementation
//! of that arithmetic here, not two. The ladder is RFC 7748 section 5's, with
//! `a24 = 39081`, 448 iterations, and every conditional swap a constant-time
//! select.

use crate::ed448::Fe;
use ic_core::ct::Choice;
use ic_core::traits::{Algorithm, KeyAgreement, SelfTest};
use ic_core::{ensure, Result, Zeroizing};

/// The length of a private key, a public key and a shared secret.
const LEN: usize = 56;

/// RFC 7748's `a24 = (A - 2) / 4` for Curve448, `A = 156326`.
const A24: u32 = 39081;

/// The RFC 7748 base point, `u = 5`.
const BASEPOINT: [u8; LEN] = {
    let mut b = [0u8; LEN];
    b[0] = 5;
    b
};

/// X448, the Diffie-Hellman function on Curve448.
pub struct X448;

impl Algorithm for X448 {
    const ID: &'static str = "x448";
    const NAME: &'static str = "X448";
}

/// Apply the RFC 7748 clamping to a scalar.
///
/// Clearing the two low bits kills the small-order component (the cofactor is
/// 4); forcing bit 447 fixes the ladder length so timing does not reveal the
/// scalar's magnitude.
fn clamp(scalar: &[u8], out: &mut [u8; LEN]) {
    out.copy_from_slice(&scalar[..LEN]);
    out[0] &= 252;
    out[LEN - 1] |= 128;
}

/// Decode a u-coordinate. RFC 7748 section 5 has values of p and above
/// accepted and reduced; 56 bytes are always below 2^448, and seven bytes to
/// a limb keeps every limb under the 2^57 the field allows.
fn decode_u(b: &[u8; LEN]) -> Fe {
    let mut l = [0u64; 8];
    for (i, limb) in l.iter_mut().enumerate() {
        let mut w = [0u8; 8];
        w[..7].copy_from_slice(&b[7 * i..7 * i + 7]);
        *limb = u64::from_le_bytes(w);
    }
    Fe(l)
}

/// `(a, b)` swapped when `swap` is 1, unchanged when it is 0, with no branch
/// and no index that depends on `swap`.
fn cswap(swap: u64, a: &Fe, b: &Fe) -> (Fe, Fe) {
    let c = Choice::from_u8(swap as u8);
    (a.select(b, c), b.select(a, c))
}

/// The ladder's state between steps: `(x2 : z2)` and `(x3 : z3)`, the
/// pending swap, and the input `x1`.
struct Ladder {
    x1: Fe,
    x2: Fe,
    z2: Fe,
    x3: Fe,
    z3: Fe,
    swap: u64,
}

impl Ladder {
    /// One step of RFC 7748 section 5's loop, for scalar bit `bit`.
    ///
    /// Out of line so that the loop around it holds only its counter and
    /// two pointers: inlined, the step's field arithmetic left no register
    /// for the counter, and the compiled-code gate cannot follow a counter
    /// kept on the stack ("Loops around calls" in docs/CONSTANT_TIME.md).
    #[inline(never)]
    fn step(&mut self, bit: u64) {
        self.swap ^= bit;
        (self.x2, self.x3) = cswap(self.swap, &self.x2, &self.x3);
        (self.z2, self.z3) = cswap(self.swap, &self.z2, &self.z3);
        self.swap = bit;

        let a = self.x2.add(&self.z2);
        let aa = a.square();
        let b = self.x2.sub(&self.z2);
        let bb = b.square();
        let e = aa.sub(&bb);
        let c = self.x3.add(&self.z3);
        let d = self.x3.sub(&self.z3);
        let da = d.mul(&a);
        let cb = c.mul(&b);
        self.x3 = da.add(&cb).square();
        self.z3 = self.x1.mul(&da.sub(&cb).square());
        self.x2 = aa.mul(&bb);
        // a24 * e as one limb product per limb, not a full multiplication.
        self.z2 = e.mul(&aa.add(&e.mul_small(A24)));
    }
}

// The ladder on MULX/ADCX/ADOX, each step one block of assembly, where the
// CPU has BMI2 and ADX; the gates are `crate::fe64`'s.
#[cfg(all(
    target_arch = "x86_64",
    not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
))]
#[allow(unsafe_code)]
mod adx;

/// RFC 7748 section 5's Montgomery ladder: `scalar * u`, for a clamped
/// `scalar`, on the fastest form of the field this CPU runs. The assembly
/// ladder (`adx`) takes the same steps in the same order, and the tests hold
/// the two to the same answers.
fn ladder(scalar: &[u8; LEN], u: &[u8; LEN]) -> [u8; LEN] {
    #[cfg(all(
        target_arch = "x86_64",
        not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
    ))]
    if let Some(out) = adx::ladder(scalar, u) {
        return out;
    }
    ladder_portable(scalar, u)
}

/// RFC 7748 section 5's Montgomery ladder on the portable field: `scalar *
/// u`. `scalar` must be clamped. The loop is a fixed 448 iterations.
fn ladder_portable(scalar: &[u8; LEN], u: &[u8; LEN]) -> [u8; LEN] {
    let x1 = decode_u(u);
    let mut l = Ladder {
        x1,
        x2: Fe::ONE,
        z2: Fe::ZERO,
        x3: x1,
        z3: Fe::ONE,
        swap: 0,
    };
    for pos in (0..448).rev() {
        l.step(u64::from((scalar[pos / 8] >> (pos & 7)) & 1));
    }
    let (x2, _) = cswap(l.swap, &l.x2, &l.x3);
    let (z2, _) = cswap(l.swap, &l.z2, &l.z3);
    x2.mul(&z2.invert()).to_bytes()
}

/// The ladder on a clamped scalar, for the compiled-code gate
/// (`scripts/check-ct.py`), through [`crate::ct_probes`].
#[cfg(feature = "ct-probes")]
#[doc(hidden)]
pub mod probes {
    /// RFC 7748's ladder on the portable field: `scalar * u` for a clamped
    /// `scalar`.
    pub fn ladder(scalar: &[u8; super::LEN], u: &[u8; super::LEN]) -> [u8; super::LEN] {
        super::ladder_portable(scalar, u)
    }

    /// The ladder on MULX/ADX, its step, and the field's product and square.
    #[cfg(all(
        target_arch = "x86_64",
        not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
    ))]
    pub use super::adx::probes as adx;
}

impl KeyAgreement for X448 {
    const PRIVATE_KEY_LEN: usize = LEN;
    const PUBLIC_KEY_LEN: usize = LEN;
    const SHARED_SECRET_LEN: usize = LEN;

    fn public_key(private_key: &[u8], out: &mut [u8]) -> Result<()> {
        ic_core::module::operational()?;
        ensure!(private_key.len() == LEN, InvalidLength, "x448 private key");
        ensure!(out.len() == LEN, InvalidLength, "x448 public key buffer");
        public_key_unscrubbed(private_key, out);
        scrub_stack();
        Ok(())
    }

    fn agree(private_key: &[u8], peer_public_key: &[u8], out: &mut [u8]) -> Result<()> {
        ic_core::module::operational()?;
        ensure!(private_key.len() == LEN, InvalidLength, "x448 private key");
        ensure!(
            peer_public_key.len() == LEN,
            InvalidLength,
            "x448 public key"
        );
        ensure!(out.len() == LEN, InvalidLength, "x448 shared secret buffer");

        let outcome = agree_unscrubbed(private_key, peer_public_key, out);
        scrub_stack();
        outcome
    }
}

/// Bytes of stack below `public_key` and `agree` scrubbed on return, in
/// hosted builds (`ic_core::stack_scrub`). The deepest secret-dependent byte
/// either operation left below its caller, measured on x86-64 on the
/// MULX/ADX ladder, the portable one and the 32-bit-limb field, was 4087
/// bytes (`agree` on MULX/ADX); 4 KiB does not clear it and 8 KiB does
/// (docs/CONSTANT_TIME.md, "Stack scrubbing after the other elliptic-curve
/// operations").
#[cfg(feature = "std")]
const STACK_SCRUB: usize = 8192;

/// Overwrite the dead frames `public_key` and `agree` left, in hosted
/// builds; nothing without `std`, as for X25519.
#[inline(always)]
fn scrub_stack() {
    #[cfg(feature = "std")]
    ic_core::stack_scrub::<STACK_SCRUB>();
}

/// `public_key` after its checks: the clamped scalar and the ladder live in
/// this frame and below it, where `scrub_stack` reaches once it returns.
#[inline(never)]
fn public_key_unscrubbed(private_key: &[u8], out: &mut [u8]) {
    let mut k = Zeroizing::new([0u8; LEN]);
    clamp(private_key, &mut k);
    out.copy_from_slice(&ladder(&k, &BASEPOINT));
}

/// `agree` after its checks, in its own frame for the same reason as
/// [`public_key_unscrubbed`].
#[inline(never)]
fn agree_unscrubbed(private_key: &[u8], peer_public_key: &[u8], out: &mut [u8]) -> Result<()> {
    let mut k = Zeroizing::new([0u8; LEN]);
    clamp(private_key, &mut k);
    let mut u = [0u8; LEN];
    u.copy_from_slice(peer_public_key);

    let shared = Zeroizing::new(ladder(&k, &u));

    // RFC 7748 section 6.2: an all-zero shared secret means the peer
    // supplied a small-order point. Refused, as X25519 refuses it.
    ensure!(
        !bool::from(ic_core::ct::is_zero(&*shared)),
        InvalidParameter,
        "x448 peer public key has small order"
    );
    out.copy_from_slice(&*shared);
    Ok(())
}

impl SelfTest for X448 {
    fn self_test() -> Result<()> {
        // RFC 7748 section 6.2: Alice's key pair.
        let mut sk = [0u8; LEN];
        ic_core::codec::hex_decode(
            b"9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d\
              d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b",
            &mut sk,
        )?;
        let mut want = [0u8; LEN];
        ic_core::codec::hex_decode(
            b"9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c\
              22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0",
            &mut want,
        )?;
        let mut got = [0u8; LEN];
        <Self as KeyAgreement>::public_key(&sk, &mut got)?;
        ensure!(ic_core::ct::verify(&want, &got), SelfTestFailed, "x448");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_core::codec::{hex, unhex};
    use std::vec;

    fn arr(s: &str) -> [u8; LEN] {
        unhex(s).unwrap().try_into().unwrap()
    }

    /// RFC 7748 section 5.2, the two X448 scalar-multiplication vectors.
    /// https://www.rfc-editor.org/rfc/rfc7748#section-5.2
    #[test]
    fn rfc7748_scalar_mult_vectors() {
        for (k, u, want) in [
            (
                "3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121\
                 700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3",
                "06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9\
                 814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086",
                "ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239f\
                 e14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f",
            ),
            (
                "203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c5\
                 38345dd77c3e4806e25f46d3315c44e0a5b4371282dd2c8d5be3095f",
                "0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b\
                 165d015894e56c4d3570bee52fe205e28a78b91cdfbde71ce8d157db",
                "884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7\
                 ad1b3ee3a5700df34321d62077e63633c575c1c954514e99da7c179d",
            ),
        ] {
            let mut out = [0u8; LEN];
            X448::agree(&arr(k), &arr(u), &mut out).unwrap();
            assert_eq!(hex(&out), want);
        }
    }

    /// Run RFC 7748 section 5.2's iterated test: `k = u = 5`, then
    /// `(k, u) = (X448(k, u), k)`; return `k` after `n` iterations.
    fn iterate(n: usize, first: Option<&str>) -> [u8; LEN] {
        let mut k = BASEPOINT;
        let mut u = BASEPOINT;
        for i in 1..=n {
            let mut kc = [0u8; LEN];
            clamp(&k, &mut kc);
            let next = ladder(&kc, &u);
            u = k;
            k = next;
            if let (1, Some(want)) = (i, first) {
                assert_eq!(hex(&k), want);
            }
        }
        k
    }

    /// After 1 and 1,000 iterations.
    #[test]
    fn rfc7748_iterated_vectors() {
        let k = iterate(
            1000,
            Some(
                "3f482c8a9f19b01e6c46ee9711d9dc14fd4bf67af30765c2ae2b846a\
                 4d23a8cd0db897086239492caf350b51f833868b9bc2b3bca9cf4113",
            ),
        );
        assert_eq!(
            hex(&k),
            "aa3b4749d55b9daf1e5b00288826c467274ce3ebbdd5c17b975e09d4\
             af6c67cf10d087202db88286e2b79fceea3ec353ef54faa26e219f38"
        );
    }

    /// After 1,000,000 iterations. Slow.
    #[test]
    #[ignore = "one million ladders; run with --ignored --release"]
    fn rfc7748_iterated_million() {
        assert_eq!(
            hex(&iterate(1_000_000, None)),
            "077f453681caca3693198420bbe515cae0002472519b3e67661a7e89\
             cab94695c8f4bcd66e61b9b9c946da8d524de3d69bd9d9d66b997e37"
        );
    }

    /// RFC 7748 section 6.2, the full Diffie-Hellman exchange.
    /// https://www.rfc-editor.org/rfc/rfc7748#section-6.2
    #[test]
    fn rfc7748_diffie_hellman() {
        let a_sk = arr("9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d\
             d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b");
        let b_sk = arr("1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d\
             6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d");
        let mut a_pk = [0u8; LEN];
        let mut b_pk = [0u8; LEN];
        X448::public_key(&a_sk, &mut a_pk).unwrap();
        X448::public_key(&b_sk, &mut b_pk).unwrap();
        assert_eq!(
            hex(&a_pk),
            "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c\
             22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0"
        );
        assert_eq!(
            hex(&b_pk),
            "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b430\
             27d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609"
        );
        let mut s1 = [0u8; LEN];
        let mut s2 = [0u8; LEN];
        X448::agree(&a_sk, &b_pk, &mut s1).unwrap();
        X448::agree(&b_sk, &a_pk, &mut s2).unwrap();
        assert_eq!(s1, s2);
        assert_eq!(
            hex(&s1),
            "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282b\
             b60c0b56fd2464c335543936521c24403085d59a449a5037514a879d"
        );
    }

    /// p = 2^448 - 2^224 - 1, little-endian.
    fn p() -> [u8; LEN] {
        let mut p = [0xffu8; LEN];
        p[28] = 0xfe;
        p
    }

    /// The identity (u = 0), u = 1 and the non-canonical zero `p` are of
    /// small order and refused.
    #[test]
    fn rejects_small_order_points() {
        let sk = [0x11u8; LEN];
        let mut out = [0u8; LEN];
        let mut one = [0u8; LEN];
        one[0] = 1;
        for pk in [[0u8; LEN], one, p()] {
            assert!(X448::agree(&sk, &pk, &mut out).is_err());
        }
    }

    #[test]
    fn rejects_wrong_lengths() {
        let mut out = [0u8; LEN];
        assert!(X448::public_key(&[0u8; 55], &mut out).is_err());
        assert!(X448::public_key(&[0u8; LEN], &mut out[..55]).is_err());
        assert!(X448::agree(&[1u8; LEN], &[0u8; 55], &mut out).is_err());
    }

    /// Clamping is applied to caller scalars: scalars that differ only in the
    /// bits it clears or sets agree.
    #[test]
    fn clamping_is_applied_to_caller_scalars() {
        let mut a = [0x42u8; LEN];
        a[LEN - 1] |= 0x80;
        let mut b = a;
        a[0] |= 0x03;
        b[0] &= !0x03;
        let mut c = a;
        c[LEN - 1] &= 0x7f; // bit 447 cleared: clamping must set it again
        let (mut pa, mut pb, mut pc) = ([0u8; LEN], [0u8; LEN], [0u8; LEN]);
        X448::public_key(&a, &mut pa).unwrap();
        X448::public_key(&b, &mut pb).unwrap();
        X448::public_key(&c, &mut pc).unwrap();
        assert_eq!(pa, pb);
        assert_eq!(pa, pc);
    }

    /// RFC 7748 section 5: u values of p and above are reduced. u = p + 5 is
    /// below 2^448 and gives the answer u = 5 does.
    #[test]
    fn non_canonical_u_is_reduced() {
        let sk = arr("9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d\
             d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b");
        // p + 5: byte 0 is 0xff + 5 = 4 carry 1, which runs up through the
        // 0xff bytes to byte 28, 0xfe, which becomes 0xff.
        let mut p5 = p();
        p5[0] = 4;
        for b in &mut p5[1..28] {
            *b = 0;
        }
        p5[28] = 0xff;
        let (mut a, mut b) = ([0u8; LEN], [0u8; LEN]);
        X448::agree(&sk, &BASEPOINT, &mut a).unwrap();
        X448::agree(&sk, &p5, &mut b).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn self_test_passes() {
        X448::self_test().unwrap();
    }

    #[cfg(all(
        target_arch = "x86_64",
        not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
    ))]
    /// One step from every combination of words that make the additions'
    /// and subtractions carry or borrow through every word and out of the
    /// top: a sum whose low word ends all ones when the carry out of the top
    /// folds back in, a difference that borrows all the way. Random states
    /// almost never do; a dropped carry in those chains passes them.
    #[test]
    fn the_assembly_step_carries_through_every_word() {
        use super::adx::to_fe;
        if !adx::available() {
            return;
        }
        let vals: [[u64; 7]; 10] = [
            [0; 7],
            [1, 0, 0, 0, 0, 0, 0],
            [0, 1, 0, 0, 0, 0, 0],
            [u64::MAX; 7],
            [
                0,
                u64::MAX,
                u64::MAX,
                u64::MAX,
                u64::MAX,
                u64::MAX,
                u64::MAX,
            ],
            [
                u64::MAX,
                u64::MAX,
                u64::MAX,
                u64::MAX,
                u64::MAX,
                u64::MAX,
                u64::MAX >> 1,
            ],
            // p and p + 1.
            [
                u64::MAX,
                u64::MAX,
                u64::MAX,
                0xffff_fffe_ffff_ffff,
                u64::MAX,
                u64::MAX,
                u64::MAX,
            ],
            [0, 0, 0, 0xffff_ffff_0000_0000, u64::MAX, u64::MAX, u64::MAX],
            [0, 0, 0, 1 << 32, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 1 << 63],
        ];
        let canon = |w: &[u64]| to_fe(&w.try_into().unwrap()).to_bytes();
        let x1 = [9u64, 0, 0, 0, 0, 0, 0];
        for a in &vals {
            for b in &vals {
                for c in &vals {
                    for d in &vals {
                        for bit in 0..2u64 {
                            let mut ws = [0u64; 128];
                            for (slot, v) in [0usize, 8, 16, 24, 32].iter().zip([&x1, a, b, c, d]) {
                                ws[*slot..*slot + 7].copy_from_slice(v);
                            }
                            let mut l = Ladder {
                                x1: to_fe(&x1),
                                x2: to_fe(a),
                                z2: to_fe(b),
                                x3: to_fe(c),
                                z3: to_fe(d),
                                swap: 0,
                            };
                            l.step(bit);
                            adx::test_step(&mut ws, bit.wrapping_neg());
                            assert_eq!(canon(&ws[8..15]), l.x2.to_bytes());
                            assert_eq!(canon(&ws[16..23]), l.z2.to_bytes());
                            assert_eq!(canon(&ws[24..31]), l.x3.to_bytes());
                            assert_eq!(canon(&ws[32..39]), l.z3.to_bytes());
                        }
                    }
                }
            }
        }
    }

    /// The assembly ladder's step against the portable one: the same swap
    /// and formulas, from states of random and extreme coordinates, under
    /// both swaps, 2000 steps chained.
    #[cfg(all(
        target_arch = "x86_64",
        not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
    ))]
    #[test]
    fn the_assembly_step_agrees_with_the_portable_step() {
        use super::adx::to_fe;
        if !adx::available() {
            return;
        }
        let edges: [[u64; 7]; 6] = [
            [0; 7],
            [1, 0, 0, 0, 0, 0, 0],
            [u64::MAX; 7],
            // p and p + 1.
            [
                u64::MAX,
                u64::MAX,
                u64::MAX,
                0xffff_fffe_ffff_ffff,
                u64::MAX,
                u64::MAX,
                u64::MAX,
            ],
            [0, 0, 0, 0xffff_ffff_0000_0000, u64::MAX, u64::MAX, u64::MAX],
            [0, 0, 0, 1 << 32, 0, 0, 0],
        ];
        let mut s = 0x2545_f491_4f6c_dd1du64;
        let mut rnd = || {
            let mut w = [0u64; 7];
            for x in w.iter_mut() {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                *x = s;
            }
            w
        };
        let canon = |w: &[u64]| to_fe(&w.try_into().unwrap()).to_bytes();
        for round in 0..40 {
            let mut start = [rnd(), rnd(), rnd(), rnd(), rnd()];
            if round < 30 {
                for (i, v) in start.iter_mut().enumerate() {
                    if (round + i) % 3 == 0 {
                        *v = edges[(round * 5 + i) % edges.len()];
                    }
                }
            }
            let mut ws = [0u64; 128];
            for (slot, v) in [0usize, 8, 16, 24, 32].iter().zip(start.iter()) {
                ws[*slot..*slot + 7].copy_from_slice(v);
            }
            let mut l = Ladder {
                x1: to_fe(&start[0]),
                x2: to_fe(&start[1]),
                z2: to_fe(&start[2]),
                x3: to_fe(&start[3]),
                z3: to_fe(&start[4]),
                swap: 0,
            };
            for i in 0..50u64 {
                let bit = ((i * 7 + round as u64) % 3) & 1;
                let swap = l.swap ^ bit;
                l.step(bit);
                adx::test_step(&mut ws, swap.wrapping_neg());
                assert_eq!(
                    canon(&ws[8..15]),
                    l.x2.to_bytes(),
                    "x2, round {round} step {i}"
                );
                assert_eq!(
                    canon(&ws[16..23]),
                    l.z2.to_bytes(),
                    "z2, round {round} step {i}"
                );
                assert_eq!(
                    canon(&ws[24..31]),
                    l.x3.to_bytes(),
                    "x3, round {round} step {i}"
                );
                assert_eq!(
                    canon(&ws[32..39]),
                    l.z3.to_bytes(),
                    "z3, round {round} step {i}"
                );
                assert_eq!(canon(&ws[0..7]), l.x1.to_bytes());
            }
        }
    }

    /// The two ladders agree on random scalars and on u-coordinates at the
    /// edges: zero, one, p - 1, p, p + 1, 2^448 - 1, 2^224 and random ones.
    #[cfg(all(
        target_arch = "x86_64",
        not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
    ))]
    #[test]
    fn the_ladders_agree() {
        if !adx::available() {
            return;
        }
        let mut us = vec![[0u8; LEN], BASEPOINT, p(), [0xffu8; LEN]];
        let mut one = [0u8; LEN];
        one[0] = 1;
        us.push(one);
        let mut pm1 = p();
        pm1[0] = 0xfe;
        us.push(pm1);
        let mut pp1 = p();
        pp1[0] = 0;
        pp1[28] = 0xff;
        for b in &mut pp1[1..28] {
            *b = 0;
        }
        us.push(pp1);
        let mut two224 = [0u8; LEN];
        two224[28] = 1;
        us.push(two224);
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        let mut byte = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s as u8
        };
        for _ in 0..8 {
            us.push(core::array::from_fn(|_| byte()));
        }
        for u in &us {
            for _ in 0..4 {
                let raw: [u8; LEN] = core::array::from_fn(|_| byte());
                let mut k = [0u8; LEN];
                clamp(&raw, &mut k);
                assert_eq!(
                    adx::ladder(&k, u).unwrap(),
                    ladder_portable(&k, u),
                    "u = {}",
                    hex(u)
                );
            }
        }
    }
}
