//! RSA key types, primality testing, and key generation.
//!
//! # What is and is not constant-time
//!
//! The private operation ([`RsaPrivateKey::raw_private`]) is constant-time in
//! the exponent. Key *generation* is not, and deliberately so: the binary GCD
//! and the trial divisions branch on candidate values. That matches every
//! mainstream implementation — generation is a one-time operation, typically
//! offline, and making it constant-time would cost far more than it buys.
//! Generate keys somewhere an attacker is not measuring.
//!
//! # CRT, and the check that makes it safe
//!
//! The private operation runs the Chinese-remainder pair modulo `p` and `q`
//! when the key carries them, which is roughly four times faster than a single
//! exponentiation modulo `n`: two half-width exponentiations cost about a
//! quarter of one full-width exponentiation, because modular multiplication is
//! quadratic in the operand size.
//!
//! CRT is also where RSA fault attacks land. If a glitch corrupts exactly one
//! of the two halves, the difference between the faulty output and the correct
//! one shares a factor with `n`, and one `gcd` recovers the private key from a
//! single bad signature. So this implementation never returns a CRT result it
//! has not checked: [`RsaPrivateKey::raw_private`] raises the output back to
//! the public exponent and compares it against the input, and on a mismatch
//! returns an error and no data at all. The check costs one exponentiation by
//! 65537 — seventeen squarings — against the thousands the private operation
//! took, so it is under one percent.
//!
//! That makes the CRT path strictly safer than the non-CRT one, which has no
//! output check to make. A key built from `n`, `e`, and `d` alone still uses
//! the slow path, because there is nothing to recombine.
//!
//! # Exponent blinding
//!
//! The CRT path does not raise to `dP` and `dQ` themselves. Each call raises
//! to `dP + kP (p - 1)` and `dQ + kQ (q - 1)`, with 64-bit `kP` and `kQ`
//! drawn afresh for that call, so the exponent that reaches the
//! exponentiation differs from one call to the next and no two traces share
//! it. The result does not change: for `x` coprime to `p`,
//! `x^(p - 1) = 1 mod p` (Fermat), so `x^(dP + k (p - 1)) = x^dP mod p`; and
//! for `x = 0 mod p` both sides are zero, since neither exponent is.
//!
//! The raw private operation takes no random source, and works without
//! `std`, so `kP` and `kQ` are not simply drawn from an RNG. They are
//! HMAC-SHA-256 under a key derived from `d` when the key is built
//! (`HMAC-SHA-256(d, "ic-rsa exponent blinding")`, `d` big-endian at the
//! modulus length), over
//!
//! ```text
//! salt (16 bytes) || fresh (16 bytes) || count (4 bytes, big-endian) || c
//! ```
//!
//! - `salt` is drawn for the key each time it is built: with `std`, from
//!   the operating system through `ic_drbg::Rng::from_os`; by [`generate`]
//!   without `std`, from its random source. So a key loaded again, or a
//!   device started again, does not repeat its factors.
//! - `fresh` is drawn from the caller's random source where the operation
//!   has one -- PSS signing, and key generation's pairwise consistency
//!   test -- and is zero otherwise (PKCS#1 v1.5 signing, OAEP decryption,
//!   [`RsaPrivateKey::raw_private`]).
//! - `count` is a per-key call counter, so two calls on the same block use
//!   different factors. It wraps after 2^32 calls, and on a target without
//!   atomic read-modify-write (Cortex-M0) it is advanced by a load and a
//!   store, so two calls racing on one key may share a value.
//! - `c` is the input block.
//!
//! The factors are secret, and unpredictable to anyone without the private
//! key, which is the attacker this is for; they are not unpredictable to the
//! key's holder, who needs nothing blinded from.
//!
//! **Without `std`, a key built with [`RsaPrivateKey::from_primes`] has a
//! salt of zero**, and its counter starts at zero each time it is built. A
//! key built again from the same primes then repeats, call for call, the
//! factors of its earlier life for the same blocks: after a restart, an
//! adversary who can choose the block (an OAEP ciphertext) or the message
//! (a PKCS#1 v1.5 signature, which is deterministic) can have the same
//! exponents used again. To avoid it without `std`, sign with PSS, which
//! draws `fresh` from its random source; or keep the key built for the
//! device's life and do not rebuild it per operation.
//!
//! The blinded exponent is always 64 bits longer than the prime, whatever
//! its value, and the exponentiation's sequence of operations depends only
//! on that length. It costs 64 more bits of exponent per half: about six
//! percent of an RSA-2048 signature, and three of an RSA-4096 one.

use crate::uint::{
    BlindedUint, Cap, Capacity, FixedModulus, FixedUint, Modulus, Uint, WideModulus, WideUint,
    MAX_BYTES, MAX_LIMBS, WIDE_BYTES, WIDE_LIMBS,
};
use core::sync::atomic::{AtomicU32, Ordering};
use ic_core::ct::Choice;
use ic_core::traits::internal::Mac;
use ic_core::traits::RandomSource;
use ic_core::{ensure, Result, WipedSlot, Zeroize, Zeroizing};
use ic_mac::HmacSha256;

/// The smallest modulus this accepts, in bits.
///
/// SP 800-131A disallows RSA below 2048 bits for new signatures.
pub const MIN_MODULUS_BITS: usize = 2048;

/// The largest modulus this accepts, in bits.
pub const MAX_MODULUS_BITS: usize = 8192;

/// The widest modulus of the 64-word capacity, in bits. Wider ones, to
/// [`MAX_MODULUS_BITS`], are held at 128 words.
const STD_MODULUS_BITS: usize = MAX_LIMBS * 64;

/// The only public exponent this generates, and the one essentially everything
/// uses.
///
/// FIPS 186-5 requires an odd public exponent between 2^16 and 2^256. Small
/// exponents like 3 are legal but leave less margin against implementation
/// mistakes, so generation always uses this one.
pub const PUBLIC_EXPONENT: u64 = 65537;

/// A public modulus, in one of the two capacities of [`crate::uint`].
///
/// # Why a wide modulus keeps only its value
///
/// Up to 4096 bits the modulus is prepared once, with its Montgomery
/// constants, as it always was: 1040 bytes. A modulus of 4097 to 8192 bits is
/// 1024 bytes on its own, and would be 2064 with `R^2 mod n` beside it; held
/// that way, every key -- every 2048-bit key included, since the larger
/// variant sets the size -- would grow by a kilobyte. So it is held as its
/// value alone, the same size as the prepared 64-word form, and each
/// operation prepares a [`WideModulus`] on its own stack
/// ([`FixedModulus::new_by_division`]). That costs one long division per
/// operation, a few percent of an 8192-bit verification and nothing that
/// shows beside a signature, and nothing at all below 4097 bits.
#[derive(Clone, Copy)]
enum PublicModulus {
    /// 2048 to 4096 bits, prepared.
    Std(Modulus),
    /// 4097 to 8192 bits: odd, checked at construction, and not prepared.
    Wide(WideUint),
}

impl PublicModulus {
    fn bits(&self) -> usize {
        match self {
            PublicModulus::Std(m) => m.value().bits(),
            PublicModulus::Wide(n) => n.bits(),
        }
    }
}

/// Prepare a wide modulus for one operation. Its value was checked odd and of
/// a supported size when the key was built, so this does not fail on a key
/// this module made; the error is for the impossible case rather than a panic.
fn prepare_wide(n: &WideUint) -> Result<WideModulus> {
    WideModulus::new_by_division(*n).ok_or(ic_core::err!(Internal, "rsa modulus"))
}

/// An RSA public key.
#[derive(Clone, Copy)]
pub struct RsaPublicKey {
    n: PublicModulus,
    e: u64,
}

impl RsaPublicKey {
    /// Build from a big-endian modulus and a public exponent.
    ///
    /// The modulus is 2048 to 8192 bits, any length in that range, odd.
    /// Leading zero bytes are ignored.
    pub fn from_components(n: &[u8], e: u64) -> Result<Self> {
        let n = &n[n.iter().position(|&b| b != 0).unwrap_or(n.len())..];
        ensure!(
            n.len() <= WIDE_BYTES,
            InvalidLength,
            "rsa modulus too large"
        );
        let bits = n
            .first()
            .map_or(0, |&top| 8 * n.len() - top.leading_zeros() as usize);
        ensure!(
            (MIN_MODULUS_BITS..=MAX_MODULUS_BITS).contains(&bits),
            InvalidParameter,
            "rsa modulus must be 2048..=8192 bits"
        );
        ensure!(
            e >= 3 && e % 2 == 1,
            InvalidParameter,
            "rsa exponent must be odd and >= 3"
        );
        let odd = n.last().is_some_and(|&b| b & 1 == 1);
        ensure!(odd, InvalidParameter, "rsa modulus must be odd");
        if bits <= STD_MODULUS_BITS {
            Self::std_from(n, e)
        } else {
            Self::wide_from(n, e)
        }
    }

    /// [`Self::from_components`] for a checked modulus of at most 4096 bits.
    ///
    /// This and [`Self::wide_from`] are out of line so that neither's
    /// temporaries sit in the other's frame: inlined together, a 2048-bit
    /// parse carried the wide value's kilobyte as well.
    #[inline(never)]
    fn std_from(n: &[u8], e: u64) -> Result<Self> {
        let value =
            Uint::from_be_bytes(n).ok_or(ic_core::err!(InvalidLength, "rsa modulus too large"))?;
        let m = Modulus::new(value)
            .ok_or(ic_core::err!(InvalidParameter, "rsa modulus must be odd"))?;
        Ok(RsaPublicKey {
            n: PublicModulus::Std(m),
            e,
        })
    }

    /// [`Self::from_components`] for a checked modulus above 4096 bits.
    #[inline(never)]
    fn wide_from(n: &[u8], e: u64) -> Result<Self> {
        let value = WideUint::from_be_bytes(n)
            .ok_or(ic_core::err!(InvalidLength, "rsa modulus too large"))?;
        Ok(RsaPublicKey {
            n: PublicModulus::Wide(value),
            e,
        })
    }

    /// The modulus size in bytes, which is also the signature size.
    pub fn size(&self) -> usize {
        self.n.bits().div_ceil(8)
    }

    /// The modulus size in bits.
    pub fn bits(&self) -> usize {
        self.n.bits()
    }

    /// The public exponent.
    pub fn exponent(&self) -> u64 {
        self.e
    }

    /// The modulus, big-endian, written into `out` (which must be [`Self::size`]).
    pub fn modulus_bytes(&self, out: &mut [u8]) -> Result<()> {
        ensure!(
            out.len() == self.size(),
            InvalidLength,
            "rsa modulus buffer"
        );
        match &self.n {
            PublicModulus::Std(m) => m.value().to_be_bytes(out),
            PublicModulus::Wide(n) => n.to_be_bytes(out),
        }
        Ok(())
    }

    /// The raw public operation, `m^e mod n`.
    ///
    /// Both the input and the output are big-endian and exactly [`Self::size`]
    /// bytes. Rejects `m >= n`, which has no valid representative.
    pub fn raw_public(&self, m: &[u8], out: &mut [u8]) -> Result<()> {
        ic_core::module::operational()?;
        let size = self.size();
        ensure!(
            m.len() == size && out.len() == size,
            InvalidLength,
            "rsa block"
        );
        match &self.n {
            PublicModulus::Std(n) => public_op(n, self.e, m, out),
            PublicModulus::Wide(n) => public_op_wide(n, self.e, m, out),
        }
    }
}

/// [`public_op`] for a modulus of the 128-word capacity, prepared here.
///
/// Out of line, so that its frame -- the prepared modulus and the
/// exponentiation's 128-word temporaries, about 9 KiB -- is not part of
/// [`RsaPublicKey::raw_public`]'s, and a key of up to 4096 bits does not pay
/// for it.
#[inline(never)]
fn public_op_wide(n: &WideUint, e: u64, m: &[u8], out: &mut [u8]) -> Result<()> {
    public_op(&prepare_wide(n)?, e, m, out)
}

/// [`RsaPublicKey::raw_public`] in one capacity, after its length checks.
fn public_op<const L: usize>(n: &FixedModulus<L>, e: u64, m: &[u8], out: &mut [u8]) -> Result<()>
where
    Cap: Capacity<L>,
{
    let value = FixedUint::<L>::from_be_bytes(m)
        .ok_or(ic_core::err!(MalformedEncoding, "rsa block too large"))?;
    ensure!(
        value.cmp_vartime(n.value()) == core::cmp::Ordering::Less,
        MalformedEncoding,
        "rsa block is not less than the modulus"
    );
    n.pow_public(&value, e).to_be_bytes(out);
    Ok(())
}

/// The Chinese-remainder parameters, when a key has them.
///
/// Held as prepared [`Modulus`] values rather than raw integers, since every
/// use needs the Montgomery constants anyway and deriving them once per key is
/// the whole point. The primes of every size this crate takes, 8192 bits
/// included, are of the 64-word capacity.
struct CrtParams {
    p: Modulus,
    q: Modulus,
    /// `e^-1 mod (p-1)`, so `m^dp = m^d mod p`.
    dp: Uint,
    /// `e^-1 mod (q-1)`.
    dq: Uint,
    /// `q^-1 mod p`, for the recombination.
    qinv: Uint,
    /// Bit width of the half-size exponentiations.
    half_bits: usize,
    /// The key the exponent blinding factors are derived under,
    /// `HMAC-SHA-256(d, BLINDING_LABEL)`; see the module docs.
    blind_key: [u8; 32],
    /// Drawn afresh each time the key is built, so that a key built again
    /// does not repeat its factors; zero without `std` outside [`generate`].
    salt: [u8; 16],
    /// Private operations begun on this key, mod 2^32: the counter the
    /// blinding factors are derived from beside the input.
    calls: AtomicU32,
}

impl CrtParams {
    /// The counter for a new private operation, advancing it.
    fn next_call(&self) -> u32 {
        #[cfg(target_has_atomic = "32")]
        {
            self.calls.fetch_add(1, Ordering::Relaxed)
        }
        // Cortex-M0 has atomic loads and stores and nothing that reads and
        // writes at once. A call that races another on the same key may read
        // the value it did; see the module docs for what that costs.
        #[cfg(not(target_has_atomic = "32"))]
        {
            let n = self.calls.load(Ordering::Relaxed);
            self.calls.store(n.wrapping_add(1), Ordering::Relaxed);
            n
        }
    }
}

impl Zeroize for CrtParams {
    fn zeroize(&mut self) {
        self.p.zeroize();
        self.q.zeroize();
        self.dp.zeroize();
        self.dq.zeroize();
        self.qinv.zeroize();
        self.blind_key.zeroize();
        self.salt.zeroize();
        self.calls.store(0, Ordering::Relaxed);
    }
}

/// The HMAC message the key's blinding key is derived from, under `d`.
const BLINDING_LABEL: &[u8] = b"ic-rsa exponent blinding";

/// Bytes of the caller's randomness mixed into the blinding factors where
/// the operation has a random source.
pub(crate) const BLINDING_FRESH: usize = 16;

/// A private exponent `d`, at the capacity of its modulus.
///
/// Held inline, not boxed: the crate does not allocate, and a key's size is
/// its largest variant's whichever it holds.
#[allow(clippy::large_enum_variant)]
enum Exponent {
    Std(Uint),
    Wide(WideUint),
}

/// What a private key holds beyond its public half; inline, as
/// [`Exponent`] is.
#[allow(clippy::large_enum_variant)]
enum Secret {
    /// `d` alone, for a key built from `n`, `e` and `d`.
    Plain(Exponent),
    /// The primes and the CRT exponents. `d` is not held beside them: it is
    /// derived again from the primes when it is asked for
    /// ([`RsaPrivateKey::exponent_bytes`]), and nothing else uses it.
    Crt(CrtParams),
}

/// The capacity-specific half of the private operation: which variant of
/// [`Exponent`] goes with a modulus of `L` words.
trait KeyClass<const L: usize>: Capacity<L> {
    fn exponent(d: &Exponent) -> Option<&FixedUint<L>>;
}

impl KeyClass<MAX_LIMBS> for Cap {
    fn exponent(d: &Exponent) -> Option<&Uint> {
        match d {
            Exponent::Std(d) => Some(d),
            Exponent::Wide(_) => None,
        }
    }
}

impl KeyClass<WIDE_LIMBS> for Cap {
    fn exponent(d: &Exponent) -> Option<&WideUint> {
        match d {
            Exponent::Wide(d) => Some(d),
            Exponent::Std(_) => None,
        }
    }
}

/// An RSA private key.
///
/// # Size
///
/// Every integer inside is a fixed-capacity buffer regardless of the key, so
/// this is around four and a half kilobytes whether it holds a 2048-bit key
/// or an 8192-bit one. That is deliberate -- it is what keeps the crate
/// allocation free -- but it is too large for a small stack. Box it on an
/// embedded target.
pub struct RsaPrivateKey {
    public: RsaPublicKey,
    /// `d`, or the CRT parameters. Present when the key was generated here or
    /// imported with its primes.
    secret: Secret,
}

impl Drop for RsaPrivateKey {
    fn drop(&mut self) {
        match &mut self.secret {
            Secret::Plain(Exponent::Std(d)) => d.zeroize(),
            Secret::Plain(Exponent::Wide(d)) => d.zeroize(),
            Secret::Crt(crt) => crt.zeroize(),
        }
    }
}

impl RsaPrivateKey {
    /// Build from a big-endian modulus, public exponent, and private exponent.
    pub fn from_components(n: &[u8], e: u64, d: &[u8]) -> Result<Self> {
        let public = RsaPublicKey::from_components(n, e)?;
        fn decode<const L: usize>(d: &[u8], n: &FixedUint<L>) -> Result<FixedUint<L>> {
            let d = FixedUint::<L>::from_be_bytes(d)
                .ok_or(ic_core::err!(InvalidLength, "rsa exponent too large"))?;
            ensure!(
                d.cmp_vartime(n) == core::cmp::Ordering::Less,
                InvalidParameter,
                "rsa private exponent must be less than the modulus"
            );
            Ok(d)
        }
        // The exponentiation runs over the full modulus width rather than d's
        // own bit length, so the timing does not reveal how large d happens to
        // be.
        let d = match &public.n {
            PublicModulus::Std(m) => Exponent::Std(decode(d, m.value())?),
            PublicModulus::Wide(n) => Exponent::Wide(decode(d, n)?),
        };
        Ok(RsaPrivateKey {
            public,
            secret: Secret::Plain(d),
        })
    }

    /// Build from the two primes, deriving everything else.
    ///
    /// This is the constructor to prefer when the primes are available: it
    /// yields a key that uses the CRT path, and it recomputes `d` and the CRT
    /// parameters rather than trusting values that may not be consistent with
    /// `p` and `q`.
    ///
    /// `p` and `q` must be distinct primes of the same bit length, and that
    /// length must be a whole number of 64-bit words: a modulus of 2048 to
    /// 8192 bits in steps of 128. Primality is *not* rechecked: that is the
    /// caller's guarantee, and it is what [`generate`] provides.
    ///
    /// With `std`, the stack below this function is overwritten on return
    /// (`ic_core::stack_scrub`): deriving `d` and the CRT parameters leaves
    /// values of the primes in dead frames.
    pub fn from_primes(p: &[u8], q: &[u8], e: u64) -> Result<Self> {
        // The key is built where `from_primes_unscrubbed` returns it, which
        // is this function's return place, and the scrub runs once it is
        // there.
        let _scrub = KeygenScrub;
        Self::from_primes_unscrubbed(p, q, e)
    }

    /// [`Self::from_primes`] without the scrub, in its own frame, so that
    /// every value of the primes lives in this frame and below it, where the
    /// caller's scrub reaches.
    #[inline(never)]
    fn from_primes_unscrubbed(p: &[u8], q: &[u8], e: u64) -> Result<Self> {
        build_in_place(|key| key.set_from_primes(p, q, e))
    }

    /// A key of zeros, for [`build_in_place`] to fill. Its secret is the CRT
    /// variant, the one a key built from primes has, so the primes and the
    /// CRT values can be derived in its own fields.
    fn blank() -> Self {
        RsaPrivateKey {
            public: RsaPublicKey {
                n: PublicModulus::Std(Modulus::BLANK),
                e: 0,
            },
            secret: Secret::Crt(CrtParams {
                p: Modulus::BLANK,
                q: Modulus::BLANK,
                dp: Uint::ZERO,
                dq: Uint::ZERO,
                qinv: Uint::ZERO,
                half_bits: 0,
                blind_key: [0u8; 32],
                salt: [0u8; 16],
                calls: AtomicU32::new(0),
            }),
        }
    }

    /// The CRT parameters, to fill in place; an error for a key without
    /// them, which [`Self::blank`] is not.
    fn crt_mut(&mut self) -> Result<&mut CrtParams> {
        match &mut self.secret {
            Secret::Crt(crt) => Ok(crt),
            Secret::Plain(_) => Err(ic_core::err!(Internal, "rsa key under construction")),
        }
    }

    /// [`Self::from_primes`] into `self`, a [`Self::blank`] key: the primes
    /// are decoded straight into the key's own moduli and everything else is
    /// derived from them there ([`Self::derive_from_primes`]).
    ///
    /// Out of line, so that its frame is not part of its callers'.
    #[inline(never)]
    fn set_from_primes(&mut self, p: &[u8], q: &[u8], e: u64) -> Result<()> {
        ensure!(e >= 3 && e % 2 == 1, InvalidParameter, "rsa exponent");
        let crt = self.crt_mut()?;
        ensure!(
            crt.p.value_mut().set_be_bytes(p),
            InvalidLength,
            "rsa prime too large"
        );
        ensure!(
            crt.q.value_mut().set_be_bytes(q),
            InvalidLength,
            "rsa prime too large"
        );
        // PKCS#1 defines qInv as q^-1 mod p, and implementations conventionally
        // store the larger factor as p. Normalizing here means an exported key
        // matches what other tools expect, and costs nothing: the two primes
        // are interchangeable up to this choice. Decoded again the other way
        // round, rather than swapped through a temporary nothing would wipe.
        if crt.p.value().cmp_vartime(crt.q.value()) == core::cmp::Ordering::Less {
            crt.p.value_mut().set_be_bytes(q);
            crt.q.value_mut().set_be_bytes(p);
        }
        self.derive_from_primes(e)
    }

    /// Everything else from the two primes, which are the values of the
    /// key's own moduli, not yet prepared, the larger first: the checks, the
    /// public key, and the CRT values, each written into its place in the
    /// key.
    ///
    /// Built where it will be kept, rather than in locals moved into a key
    /// returned by value, because each move is a copy and a copy left behind
    /// belongs to no one: nothing wipes a moved-from slot, and without `std`
    /// nothing scrubs the stack after.
    fn derive_from_primes(&mut self, e: u64) -> Result<()> {
        let crt = self.crt_mut()?;
        ensure!(
            crt.p.value().bits() == crt.q.value().bits(),
            InvalidParameter,
            "rsa primes must be the same size"
        );
        ensure!(
            crt.p.value().cmp_vartime(crt.q.value()) != core::cmp::Ordering::Equal,
            InvalidParameter,
            "rsa primes must be distinct"
        );
        let half_bits = crt.p.value().bits();
        ensure!(
            half_bits % 64 == 0,
            Unsupported,
            "rsa primes must be a whole number of words"
        );
        // The modulus's capacity, from its width, which is public.
        if 2 * half_bits <= STD_MODULUS_BITS {
            from_primes_in::<MAX_LIMBS>(self, e)
        } else {
            from_primes_in::<WIDE_LIMBS>(self, e)
        }
    }

    /// The primes, big-endian, when the key has them.
    ///
    /// Each buffer must be half the modulus size. Returns
    /// `Err(Unsupported)` for a key built from `n`, `e`, and `d` alone. The
    /// caller is responsible for erasing the output.
    pub fn prime_bytes(&self, p_out: &mut [u8], q_out: &mut [u8]) -> Result<()> {
        let crt = self.crt().ok_or(ic_core::err!(
            Unsupported,
            "this key does not carry its primes"
        ))?;
        let half = self.size() / 2;
        ensure!(
            p_out.len() == half && q_out.len() == half,
            InvalidLength,
            "rsa prime buffer"
        );
        crt.p.value().to_be_bytes(p_out);
        crt.q.value().to_be_bytes(q_out);
        Ok(())
    }

    /// The three CRT exponents — `dP`, `dQ`, and `qInv` — big-endian.
    ///
    /// Each buffer must be half the modulus size. These are what PKCS#1
    /// `RSAPrivateKey` carries beyond the primes. The caller is responsible for
    /// erasing the output.
    pub fn crt_exponent_bytes(
        &self,
        dp_out: &mut [u8],
        dq_out: &mut [u8],
        qinv_out: &mut [u8],
    ) -> Result<()> {
        let crt = self.crt().ok_or(ic_core::err!(
            Unsupported,
            "this key does not carry crt parameters"
        ))?;
        let half = self.size() / 2;
        ensure!(
            dp_out.len() == half && dq_out.len() == half && qinv_out.len() == half,
            InvalidLength,
            "rsa crt buffer"
        );
        crt.dp.to_be_bytes(dp_out);
        crt.dq.to_be_bytes(dq_out);
        crt.qinv.to_be_bytes(qinv_out);
        Ok(())
    }

    fn crt(&self) -> Option<&CrtParams> {
        match &self.secret {
            Secret::Crt(crt) => Some(crt),
            Secret::Plain(_) => None,
        }
    }

    /// Whether the private operation will take the CRT path.
    ///
    /// Reported so a caller can tell a fast key from a slow one, and so the
    /// tests can assert which path they exercised.
    #[must_use]
    pub fn uses_crt(&self) -> bool {
        self.crt().is_some()
    }

    /// The matching public key.
    pub fn public_key(&self) -> &RsaPublicKey {
        &self.public
    }

    /// The modulus size in bytes.
    pub fn size(&self) -> usize {
        self.public.size()
    }

    /// The raw private operation, `c^d mod n`, constant-time in `d`.
    ///
    /// With `std`, the stack below this function is overwritten on return
    /// (`ic_core::stack_scrub`): the exponentiations' dead frames hold the
    /// window tables, the reductions of `c` modulo the primes and the
    /// half-results, which nothing else overwrites.
    pub fn raw_private(&self, c: &[u8], out: &mut [u8]) -> Result<()> {
        self.raw_private_fresh(c, out, None)
    }

    /// [`Self::raw_private`] with `fresh`, bytes drawn from the caller's
    /// random source, mixed into the exponent blinding factors (see the
    /// module docs): for the operations that have a random source.
    pub(crate) fn raw_private_fresh(
        &self,
        c: &[u8],
        out: &mut [u8],
        fresh: Option<&[u8; BLINDING_FRESH]>,
    ) -> Result<()> {
        ic_core::module::operational()?;
        let size = self.size();
        ensure!(
            c.len() == size && out.len() == size,
            InvalidLength,
            "rsa block"
        );
        let outcome = self.raw_private_unscrubbed(c, out, fresh);
        // Which capacity the modulus is held at is public.
        scrub_stack(matches!(self.public.n, PublicModulus::Wide(_)));
        outcome
    }

    /// [`Self::raw_private`] after its checks, in its own frame, so that the
    /// exponentiation lives in this frame and below it, where `scrub_stack`
    /// reaches once it returns.
    #[inline(never)]
    fn raw_private_unscrubbed(
        &self,
        c: &[u8],
        out: &mut [u8],
        fresh: Option<&[u8; BLINDING_FRESH]>,
    ) -> Result<()> {
        let e = self.public.e;
        match &self.public.n {
            PublicModulus::Std(n) => private_op(n, e, &self.secret, c, out, fresh),
            PublicModulus::Wide(n) => private_op_wide(n, e, &self.secret, c, out, fresh),
        }
    }

    /// The private exponent, big-endian, written into `out`.
    ///
    /// For serializing a key. The caller is responsible for erasing `out`.
    /// A key built from its primes derives `d = e^-1 mod (p-1)(q-1)` again
    /// here, as [`RsaPrivateKey::from_primes`] did, rather than holding it.
    pub fn exponent_bytes(&self, out: &mut [u8]) -> Result<()> {
        ensure!(
            out.len() == self.size(),
            InvalidLength,
            "rsa exponent buffer"
        );
        match &self.secret {
            Secret::Plain(Exponent::Std(d)) => d.to_be_bytes(out),
            Secret::Plain(Exponent::Wide(d)) => d.to_be_bytes(out),
            Secret::Crt(crt) => {
                let e = self.public.e;
                match &self.public.n {
                    PublicModulus::Std(_) => crt_exponent_bytes::<MAX_LIMBS>(crt, e, out)?,
                    PublicModulus::Wide(_) => crt_exponent_bytes::<WIDE_LIMBS>(crt, e, out)?,
                }
            }
        }
        Ok(())
    }

    /// Calls `f` with the address and length of each region that holds secret
    /// state: `d` for a key without its primes, and otherwise the CRT
    /// parameters derived from the primes (the two primes with their
    /// Montgomery constants, and `dP`, `dQ`, `qInv`). The public modulus, the
    /// exponent and the key's shape are not reported.
    ///
    /// For the Valgrind harness in `ctgrind/`, which marks these regions
    /// undefined to see what depends on them. It is not part of the API.
    #[doc(hidden)]
    pub fn for_each_secret_region(&self, mut f: impl FnMut(*const u8, usize)) {
        fn region<T>(value: &T, f: &mut impl FnMut(*const u8, usize)) {
            f(value as *const T as *const u8, core::mem::size_of::<T>());
        }
        match &self.secret {
            Secret::Plain(Exponent::Std(d)) => region(d, &mut f),
            Secret::Plain(Exponent::Wide(d)) => region(d, &mut f),
            Secret::Crt(crt) => {
                crt.p.for_each_secret_region(&mut f);
                crt.q.for_each_secret_region(&mut f);
                region(&crt.dp, &mut f);
                region(&crt.dq, &mut f);
                region(&crt.qinv, &mut f);
                region(&crt.blind_key, &mut f);
            }
        }
    }

    /// Sets the exponent blinding counter (see the module docs) to `value`.
    ///
    /// For the stack-scrub test in `tests/`, which compares two runs of the
    /// private operation and needs them to use the same blinding factors.
    /// Only in the crate's own tests, and with the `test-hooks` feature,
    /// which only this crate's dev-dependency on itself enables: not API,
    /// and in no other build.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn set_blinding_counter(&self, value: u32) {
        if let Some(crt) = self.crt() {
            crt.calls.store(value, Ordering::Relaxed);
        }
    }

    /// The exponent blinding values the private operation on `c` uses when
    /// the counter is `count`, big-endian: the key's blinding key into
    /// `blind_key`, `kP` then `kQ` into `factors`, and the blinded exponents
    /// `dP + kP (p - 1)` and `dQ + kQ (q - 1)`, half the modulus size and
    /// eight bytes, into `dp_out` and `dq_out`. `Err(Unsupported)` for a key
    /// without its primes.
    ///
    /// For the residue tests in `tests/`, which look for these values in
    /// dead stack. Computed by the private operation's own functions, for
    /// an operation without `fresh`. Built only as
    /// [`Self::set_blinding_counter`] is: it reads the blinding key, which
    /// is secret. The caller is responsible for erasing the output.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn blinding_values(
        &self,
        c: &[u8],
        count: u32,
        blind_key: &mut [u8; 32],
        factors: &mut [u8; 16],
        dp_out: &mut [u8],
        dq_out: &mut [u8],
    ) -> Result<()> {
        let crt = self.crt().ok_or(ic_core::err!(
            Unsupported,
            "this key does not carry crt parameters"
        ))?;
        let len = self.size() / 2 + 8;
        ensure!(
            c.len() == self.size() && dp_out.len() == len && dq_out.len() == len,
            InvalidLength,
            "rsa blinding buffer"
        );
        let mut k = Zeroizing::new([0u64; 2]);
        blinding_factors(crt, count, None, c, &mut k)?;
        blind_key.copy_from_slice(&crt.blind_key);
        factors[..8].copy_from_slice(&k[0].to_be_bytes());
        factors[8..].copy_from_slice(&k[1].to_be_bytes());
        let mut exp = Zeroizing::new(BlindedUint::ZERO);
        for (m, d, k, out) in [
            (&crt.p, &crt.dp, k[0], dp_out),
            (&crt.q, &crt.dq, k[1], dq_out),
        ] {
            blind_exponent(m, d, k, &mut exp);
            exp.to_be_bytes(out);
        }
        Ok(())
    }
}

/// Build a key in place: `f` fills a [`RsaPrivateKey::blank`] key held in a
/// [`WipedSlot`] of this frame, and the finished key is moved out into the
/// return place. The slot's bytes, which still hold everything the move
/// copied, are wiped when it drops; on an error the key, part-filled, drops
/// there first, and its own drop wipes it as well.
///
/// Returning the local instead left it behind whole: the compiler built the
/// key in a local of this frame and copied it out, even when that local was
/// the `Ok` returned, because on an unwind the local is the one to be
/// dropped; and nothing wipes a slot moved from.
#[inline(always)]
fn build_in_place(f: impl FnOnce(&mut RsaPrivateKey) -> Result<()>) -> Result<RsaPrivateKey> {
    let mut slot = WipedSlot::new();
    f(slot.slot().insert(RsaPrivateKey::blank()))?;
    slot.take()
        .ok_or(ic_core::err!(Internal, "rsa key under construction"))
}

/// [`RsaPrivateKey::derive_from_primes`] once the primes are checked and
/// ordered, with the modulus at `O` words. Not inlined, so the two
/// instantiations do not share one frame and a key of up to 4096 bits takes
/// the stack it did.
///
/// The public key is derived into the key, and `dP`, `dQ` and `qInv` into
/// its CRT parameters, where the primes are prepared. What is derived on the
/// way, `p - 1`, `q - 1`, `phi(n)` and `d`, is held in values of this frame
/// that are wiped on every return.
#[inline(never)]
fn from_primes_in<const O: usize>(key: &mut RsaPrivateKey, e: u64) -> Result<()>
where
    Cap: Capacity<O>,
{
    let RsaPrivateKey { public, secret } = key;
    let crt = match secret {
        Secret::Crt(crt) => crt,
        Secret::Plain(_) => return Err(ic_core::err!(Internal, "rsa key under construction")),
    };
    let half_bits = crt.p.value().bits();
    let half_limbs = half_bits / 64;

    let n = mul_vartime::<MAX_LIMBS, O>(crt.p.value(), crt.q.value(), half_limbs, half_limbs);
    let mut n_bytes = [[0u8; 8]; O];
    let n_bytes = n_bytes.as_flattened_mut();
    let size = n.bits().div_ceil(8);
    n.to_be_bytes(&mut n_bytes[..size]);
    *public = RsaPublicKey::from_components(&n_bytes[..size], e)?;

    let one = Uint::one();
    let mut p1 = Zeroizing::new(Uint::ZERO);
    *p1 = *crt.p.value();
    p1.sub_assign(&one, half_limbs);
    let mut q1 = Zeroizing::new(Uint::ZERO);
    *q1 = *crt.q.value();
    q1.sub_assign(&one, half_limbs);

    let full_limbs = public.bits().div_ceil(64);
    let mut phi = Zeroizing::new(FixedUint::<O>::ZERO);
    mul_vartime_into::<MAX_LIMBS, O>(&p1, &q1, half_limbs, half_limbs, &mut phi);
    let mut d = Zeroizing::new(FixedUint::<O>::ZERO);
    ensure!(
        modinv_even_modulus_into(&FixedUint::<O>::from_u64(e), &phi, full_limbs, &mut d),
        InvalidParameter,
        "rsa exponent is not coprime to phi(n)"
    );

    // dp and dq are e^-1 modulo p-1 and q-1. Deriving them this way rather
    // than as d mod (p-1) avoids needing a general big-integer division,
    // and gives the same answer: both satisfy e * dp = 1 mod (p-1).
    let e_uint = Uint::from_u64(e);
    ensure!(
        modinv_even_modulus_into(&e_uint, &p1, half_limbs, &mut crt.dp),
        InvalidParameter,
        "rsa exponent is not coprime to p-1"
    );
    ensure!(
        modinv_even_modulus_into(&e_uint, &q1, half_limbs, &mut crt.dq),
        InvalidParameter,
        "rsa exponent is not coprime to q-1"
    );
    derive_blind_key::<O>(&d, size, &mut crt.blind_key)?;
    // The key's salt, so that building it again does not repeat its
    // blinding factors. Without `std`, `generate` draws it from its own
    // random source, and `from_primes` has none (see the module docs).
    #[cfg(feature = "std")]
    ic_drbg::Rng::from_os()?.fill(&mut crt.salt)?;

    ensure!(crt.p.prepare(), InvalidParameter, "p must be odd");
    ensure!(crt.q.prepare(), InvalidParameter, "q must be odd");
    ensure!(
        crt.p.invert_vartime_into(crt.q.value(), &mut crt.qinv),
        InvalidParameter,
        "q has no inverse modulo p"
    );
    crt.half_bits = half_bits;

    if !crt_usable(crt, full_limbs) {
        // Not reachable from the checks above -- whole-word primes of one
        // length always fill their top limb and make a modulus of twice their
        // width -- but if it were, `d` alone still makes a working key.
        crt.zeroize();
        *secret = Secret::Plain(if O == MAX_LIMBS {
            Exponent::Std(d.resize())
        } else {
            Exponent::Wide(d.resize())
        });
    }
    Ok(())
}

/// The key's exponent blinding key, `HMAC-SHA-256(d, BLINDING_LABEL)`, with
/// `d` big-endian at the modulus length, `size` bytes, into `out`. The bytes
/// of `d` and the HMAC state are wiped here.
fn derive_blind_key<const O: usize>(
    d: &FixedUint<O>,
    size: usize,
    out: &mut [u8; 32],
) -> Result<()> {
    let mut d_bytes = [[0u8; 8]; O];
    let d_bytes = d_bytes.as_flattened_mut();
    ensure!(size <= d_bytes.len(), Internal, "rsa exponent");
    d.to_be_bytes(&mut d_bytes[..size]);
    let mut slot: Option<HmacSha256> = None;
    let keyed = HmacSha256::new_in(&mut slot, &d_bytes[..size]).map(|mac| {
        mac.update(BLINDING_LABEL);
        mac.finalize_into(out);
    });
    d_bytes.zeroize();
    keyed
}

/// `kP` and `kQ` for the private operation on `c`, the input block, as the
/// key's `count`-th call, with `fresh` from the caller's random source if
/// it has one: the first sixteen bytes of
/// `HMAC-SHA-256(blind_key, salt || fresh || count || c)`, `fresh` zero
/// where there is none and the count four bytes big-endian, into `k` as two
/// big-endian words. The HMAC state and the tag are wiped here; `k` is the
/// caller's to wipe.
fn blinding_factors(
    crt: &CrtParams,
    count: u32,
    fresh: Option<&[u8; BLINDING_FRESH]>,
    c: &[u8],
    k: &mut [u64; 2],
) -> Result<()> {
    let mut slot: Option<HmacSha256> = None;
    let mac = HmacSha256::new_in(&mut slot, &crt.blind_key)?;
    mac.update(&crt.salt);
    mac.update(fresh.unwrap_or(&[0u8; BLINDING_FRESH]));
    mac.update(&count.to_be_bytes());
    mac.update(c);
    let mut tag = Zeroizing::new([0u8; 16]);
    mac.finalize_into(&mut tag[..]);
    for (word, bytes) in k.iter_mut().zip(tag.chunks_exact(8)) {
        *word = bytes.iter().fold(0u64, |w, &b| (w << 8) | u64::from(b));
    }
    Ok(())
}

/// `out = d + k (p - 1)`, for `d` and the prime `p` of `m.limbs()` words:
/// one word more than the prime, whatever the values. Every word is computed
/// whatever `k` is, by multiply-and-add with carries; nothing branches on
/// the values. `p` is odd, so `p - 1` is `p` with its low bit cleared.
fn blind_exponent(m: &Modulus, d: &Uint, k: u64, out: &mut BlindedUint) {
    let limbs = m.limbs();
    let p = m.value();
    *out = BlindedUint::ZERO;
    let mut carry = 0u64;
    for i in 0..limbs {
        // Which word is the low one is public.
        let w = if i == 0 { p.0[0] & !1 } else { p.0[i] };
        (out.0[i], carry) = crate::uint::mac(d.0[i], w, k, carry);
    }
    out.0[limbs] = carry;
}

/// `base^(d + k (p - 1)) mod p`, which is `base^d mod p`, into `out`, over
/// an exponent of a fixed `bits(p) + 64` bits. The blinded exponent is wiped
/// here. The private operation runs both halves through [`blinded_pow2`];
/// this is the one-half form its tests compare against.
#[cfg(test)]
fn blinded_pow(m: &Modulus, base: &Uint, d: &Uint, k: u64, half_bits: usize, out: &mut Uint) {
    let mut exp = Zeroizing::new(BlindedUint::ZERO);
    blind_exponent(m, d, k, &mut exp);
    m.pow_into_exp(base, &exp, half_bits + 64, out);
}

/// [`blinded_pow`] for both halves of the CRT, `base[0]` under `p` with
/// `dP` and `k[0]`, `base[1]` under `q` with `dQ` and `k[1]`, into `out[0]`
/// and `out[1]`: together, where the backend runs the two in one loop
/// ([`Modulus::pow2_into_exp`]). Both blinded exponents are wiped here.
fn blinded_pow2(crt: &CrtParams, base: [&Uint; 2], k: [u64; 2], out: [&mut Uint; 2]) {
    let mut ep = Zeroizing::new(BlindedUint::ZERO);
    let mut eq = Zeroizing::new(BlindedUint::ZERO);
    blind_exponent(&crt.p, &crt.dp, k[0], &mut ep);
    blind_exponent(&crt.q, &crt.dq, k[1], &mut eq);
    crt.p
        .pow2_into_exp(&crt.q, base, [&ep, &eq], crt.half_bits + 64, out);
}

/// `d = e^-1 mod (p-1)(q-1)` from a key's CRT parameters, at the capacity
/// `O` of its modulus, written big-endian into `out`: what [`from_primes_in`]
/// derived and did not keep. `d` and what it is derived from are held in
/// values of this frame and wiped. Not inlined, for the reason
/// [`from_primes_in`] is not.
#[inline(never)]
fn crt_exponent_bytes<const O: usize>(crt: &CrtParams, e: u64, out: &mut [u8]) -> Result<()>
where
    Cap: Capacity<O>,
{
    let half_limbs = crt.p.limbs();
    let one = Uint::one();
    let mut p1 = Zeroizing::new(Uint::ZERO);
    *p1 = *crt.p.value();
    p1.sub_assign(&one, half_limbs);
    let mut q1 = Zeroizing::new(Uint::ZERO);
    *q1 = *crt.q.value();
    q1.sub_assign(&one, half_limbs);
    let mut phi = Zeroizing::new(FixedUint::<O>::ZERO);
    mul_vartime_into::<MAX_LIMBS, O>(&p1, &q1, half_limbs, half_limbs, &mut phi);
    let mut d = Zeroizing::new(FixedUint::<O>::ZERO);
    ensure!(
        modinv_even_modulus_into(&FixedUint::<O>::from_u64(e), &phi, 2 * half_limbs, &mut d),
        Internal,
        "rsa exponent"
    );
    d.to_be_bytes(out);
    Ok(())
}

/// Bytes of stack below [`RsaPrivateKey::raw_private`] scrubbed on return, in
/// hosted builds (`ic_core::stack_scrub`), for a modulus of the 64-word
/// capacity, to 4096 bits. The deepest key-dependent byte the private
/// operation left below its caller on x86-64, at 2048, 3072 and 4096 bits,
/// was 16271 bytes on the IFMA backend and 28279 on MULX/ADX; 32 KiB is the
/// next power of two (docs/CONSTANT_TIME.md, "Stack scrubbing after the RSA
/// private operation").
#[cfg(feature = "std")]
const STACK_SCRUB: usize = 32768;

/// The same for a modulus of the 128-word capacity, above 4096 bits: the
/// deepest key-dependent byte measured at 8192 bits was 44479, and 32 KiB
/// left 551 to 1093 of them.
#[cfg(feature = "std")]
const STACK_SCRUB_WIDE: usize = 65536;

/// Overwrite the dead frames the private operation left, in hosted builds;
/// nothing without `std`, where a 32 or 64 KiB frame does not belong on a
/// constrained stack.
#[inline(always)]
fn scrub_stack(wide: bool) {
    #[cfg(feature = "std")]
    if wide {
        ic_core::stack_scrub::<STACK_SCRUB_WIDE>();
    } else {
        ic_core::stack_scrub::<STACK_SCRUB>();
    }
    #[cfg(not(feature = "std"))]
    let _ = wide;
}

/// Bytes of stack below [`generate`] and [`RsaPrivateKey::from_primes`]
/// scrubbed on return, in hosted builds, at every key size. The deepest
/// secret-dependent byte key generation left below its caller on x86-64 was
/// 34911 bytes at 2048 to 4096 bits on the IFMA, MULX/ADX and portable
/// backends, and 48911 at 6144 and 8192 bits; `from_primes` alone, 38231 at
/// any size. 64 KiB is the next power of two above all of them, and 32 KiB
/// left some of each (docs/CONSTANT_TIME.md,
/// "Stack scrubbing after RSA key generation and finite-field
/// Diffie-Hellman"). Key generation takes milliseconds to minutes, and the
/// scrub some 1.4 microseconds.
#[cfg(feature = "std")]
const STACK_SCRUB_KEYGEN: usize = 65536;

/// Overwrite the dead frames key generation left, in hosted builds; nothing
/// without `std`, as for [`scrub_stack`].
#[inline(always)]
fn scrub_stack_keygen() {
    #[cfg(feature = "std")]
    ic_core::stack_scrub::<STACK_SCRUB_KEYGEN>();
}

/// [`scrub_stack_keygen`] when it drops: held by [`generate`] and
/// [`RsaPrivateKey::from_primes`] across a tail call, so the scrub runs after
/// the key is in their return place rather than before a move into it.
struct KeygenScrub;

impl Drop for KeygenScrub {
    fn drop(&mut self) {
        scrub_stack_keygen();
    }
}

/// [`private_op`] for a modulus of the 128-word capacity, prepared here; out
/// of line for the reason [`public_op_wide`] is, with the 16 KiB window table
/// of a plain exponentiation besides.
#[inline(never)]
fn private_op_wide(
    n: &WideUint,
    e: u64,
    secret: &Secret,
    c: &[u8],
    out: &mut [u8],
    fresh: Option<&[u8; BLINDING_FRESH]>,
) -> Result<()> {
    private_op(&prepare_wide(n)?, e, secret, c, out, fresh)
}

/// [`RsaPrivateKey::raw_private`] in one capacity, after its length checks.
fn private_op<const L: usize>(
    n: &FixedModulus<L>,
    e: u64,
    secret: &Secret,
    c: &[u8],
    out: &mut [u8],
    fresh: Option<&[u8; BLINDING_FRESH]>,
) -> Result<()>
where
    Cap: KeyClass<L>,
{
    let value = FixedUint::<L>::from_be_bytes(c)
        .ok_or(ic_core::err!(MalformedEncoding, "rsa block too large"))?;
    ensure!(
        value.cmp_vartime(n.value()) == core::cmp::Ordering::Less,
        MalformedEncoding,
        "rsa block is not less than the modulus"
    );
    let mut result = match secret {
        Secret::Crt(crt) => crt_private(n, e, crt, &value, c, fresh)?,
        Secret::Plain(d) => {
            let d = <Cap as KeyClass<L>>::exponent(d)
                .ok_or(ic_core::err!(Internal, "rsa exponent capacity"))?;
            // Over the full width of the modulus, whatever d's own length.
            n.pow(&value, d, n.value().bits())
        }
    };
    result.to_be_bytes(out);
    result.zeroize();
    Ok(())
}

/// `c^d mod n` by the Chinese remainder theorem, with the result verified
/// before it is returned.
///
/// ```text
/// m1 = c^dp mod p
/// m2 = c^dq mod q
/// h  = qInv * (m1 - m2) mod p
/// m  = m2 + q * h
/// ```
///
/// The verification at the end is not optional and not a debug assertion.
/// See the module docs: without it, one faulted half-exponentiation hands
/// an attacker the factorization of `n`.
///
/// The exponents are `dP` and `dQ` blinded by fresh multiples of `p - 1` and
/// `q - 1` (see the module docs), which leaves `m1` and `m2` as they were.
///
/// The primes are of the 64-word capacity at every size; `n`, `c` and the
/// result are of `n`'s. `c_bytes` is `c` as the caller gave it, which the
/// blinding factors are derived from.
fn crt_private<const L: usize>(
    n: &FixedModulus<L>,
    e: u64,
    crt: &CrtParams,
    c: &FixedUint<L>,
    c_bytes: &[u8],
    fresh: Option<&[u8; BLINDING_FRESH]>,
) -> Result<FixedUint<L>>
where
    Cap: Capacity<L>,
{
    let half_limbs = crt.p.limbs();

    let mut k = Zeroizing::new([0u64; 2]);
    blinding_factors(crt, crt.next_call(), fresh, c_bytes, &mut k)?;
    #[cfg(test)]
    tests::LAST_BLINDING.with(|last| last.set(*k));
    #[cfg(test)]
    tests::LAST_FRESH.with(|last| last.set(fresh.copied()));

    // Every value from here to `m` is secret -- `c mod p` alone factors `n`
    // -- and is wiped when it goes out of scope, so that no build leaves it
    // in this frame, `std` or not.
    let cp = Zeroizing::new(crt.p.reduce_wide(c));
    let cq = Zeroizing::new(crt.q.reduce_wide(c));
    let mut m1 = Zeroizing::new(Uint::ZERO);
    let mut m2 = Zeroizing::new(Uint::ZERO);
    blinded_pow2(crt, [&cp, &cq], [k[0], k[1]], [&mut m1, &mut m2]);

    // h = qInv * (m1 - m2) mod p. The subtraction is modulo p, so m2 is
    // first brought into p's range; it is already below q, and p and q are
    // the same width.
    let m2_mod_p = Zeroizing::new(crt.p.reduce_once(&m2));
    let diff = Zeroizing::new(crt.p.sub_mod(&m1, &m2_mod_p));
    let h = Zeroizing::new(crt.p.mul_mod(&crt.qinv, &diff));

    // m = m2 + q * h, computed at full width. Both q and h are below 2^half,
    // so the product fits the modulus width and the sum cannot overflow it.
    let mut m = mul_vartime::<MAX_LIMBS, L>(crt.q.value(), &h, half_limbs, half_limbs);
    let mut carry = 0u64;
    for (i, w) in m.0[..n.limbs()].iter_mut().enumerate() {
        (*w, carry) = crate::uint::adc(*w, m2.0.get(i).copied().unwrap_or(0), carry);
    }

    // Raise it back to the public exponent and compare. A fault in either
    // half changes `m`, and then this comparison fails.
    let check = n.pow_public(&m, e);
    if !bool::from(check.ct_eq(c, n.limbs())) {
        // Withheld, and not left in this frame either.
        m.zeroize();
        return Err(ic_core::err!(
            Internal,
            "rsa crt result failed its verification; the output is withheld"
        ));
    }
    Ok(m)
}

// ---------------------------------------------------------------------------
// Key generation
// ---------------------------------------------------------------------------

/// Miller-Rabin rounds key generation runs on each candidate, each with a base
/// drawn at random from the key generator's RNG (FIPS 186-5 B.3.1).
///
/// Eight rounds bound the chance that a composite passes at 4^-8 = 2^-16. That
/// is a per-candidate bound, and it does not depend on which composite was
/// drawn. FIPS 186-5 Table B.1 gives a minimum round count for each prime size;
/// it was not checked against the published standard when this was written
/// (the PDF could not be read), so 8 is kept, which is at least the current
/// count. Lowering it needs that table, from the standard, in hand.
const KEYGEN_ROUNDS: usize = 8;

/// Primes below 256, for trial division.
///
/// Rejecting candidates with a small factor before the first Miller-Rabin round
/// removes around 80% of them for a tiny fraction of the cost.
const SMALL_PRIMES: [u64; 54] = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193,
    197, 199, 211, 223, 227, 229, 233, 239, 241, 251,
];

/// Full-width multiplication, `a * b`, into a capacity of `O` words.
///
/// Variable time in the *widths* only: it branches on `a_limbs`, `b_limbs` and
/// the capacity, which are public, and never on a value. That matters, because
/// this is not only key generation's: the CRT path computes `q * h` with it on
/// every private operation, and both are secret. Its products are
/// [`crate::uint::mac`], so on 32-bit RISC-V they are the constant-time form.
fn mul_vartime<const A: usize, const O: usize>(
    a: &FixedUint<A>,
    b: &FixedUint<A>,
    a_limbs: usize,
    b_limbs: usize,
) -> FixedUint<O> {
    let mut out = FixedUint::<O>::ZERO;
    mul_vartime_into(a, b, a_limbs, b_limbs, &mut out);
    out
}

/// [`mul_vartime`] into `out`, which it overwrites: for a secret product,
/// which the other form builds in a local and copies.
fn mul_vartime_into<const A: usize, const O: usize>(
    a: &FixedUint<A>,
    b: &FixedUint<A>,
    a_limbs: usize,
    b_limbs: usize,
    out: &mut FixedUint<O>,
) {
    *out = FixedUint::<O>::ZERO;
    for i in 0..a_limbs {
        // `b` through `black_box` on each row. Without it, at a constant
        // width, `b`'s words were loaded once for the whole product, and
        // those the registers could not hold were spilled to the frame this
        // is inlined into, where they stayed: in key generation, half of a
        // prime. The reloads cost nothing measurable: the private operation
        // does one such product beside two exponentiations.
        let b = core::hint::black_box(b);
        let mut carry = 0u64;
        for j in 0..b_limbs {
            if i + j >= O {
                break;
            }
            (out.0[i + j], carry) = crate::uint::mac(out.0[i + j], a.0[i], b.0[j], carry);
        }
        if i + b_limbs < O {
            out.0[i + b_limbs] = out.0[i + b_limbs].wrapping_add(carry);
        }
    }
}

/// Miller-Rabin probable-primality test with `rounds` random bases, as FIPS 186-5
/// Appendix B.3.1 specifies.
///
/// # Why random bases
///
/// The bases used to be the first primes, fixed. That made the test deterministic,
/// but a composite can be built to pass a known base set: Wycheproof's
/// `primality_test.json` contains twenty such composites (cases 22 to 25, 31, 32,
/// 38, 87 and 105 to 116 pass the first twelve prime bases). With bases drawn
/// from the RBG, every odd composite passes a round with probability at most 1/4
/// (Rabin, 1980), whatever the composite, so `rounds` rounds err with probability
/// at most 4^-rounds. The error bound is per candidate, and it holds for any
/// candidate, not only for candidates this library generates.
///
/// # Constant time
///
/// The candidate is secret, and so is every value derived from it. The range test
/// on each drawn base (`b <= 1` or `b >= w - 1`) is computed with borrows, and the
/// only branch in it is the retry decision. That branch reveals one thing: that
/// one uniformly drawn `b` of `wlen` bits fell outside `[2, w - 2]`. The chance of
/// that is `(2^wlen - w + 3) / 2^wlen`, which for key generation's candidates (top
/// two bits set, so `w >= 3 * 2^(wlen - 2)`) is at most 1/4. The exponentiations
/// are [`Modulus::pow`], the crate's constant-time exponentiation, over the secret
/// exponent `d`.
///
/// The early exits are the structure this test has always had, unchanged: a
/// round whose first value is 1 or `n - 1` continues, and a round that finds no
/// witness returns composite at once. Those branches are on the values of the
/// candidate's powers, so they are not constant time. They fire only for a
/// composite, and only for a composite that was going to be discarded: for a
/// prime, every round continues. Trial division ([`SMALL_PRIMES`]) also branches
/// on the candidate, as it always has.
///
/// `b`, the prepared modulus and the intermediate values are held in values
/// of this frame, each written where it lies rather than moved in, and wiped
/// on the way out: the candidate key generation accepts is a prime of the
/// key.
fn is_probable_prime<R: RandomSource + ?Sized>(
    candidate: &Uint,
    limbs: usize,
    rounds: usize,
    rng: &mut R,
) -> Result<bool> {
    // Zero is even. One is odd, and below would never terminate on it: n - 1 is
    // zero, and the loop that strips factors of two never ends.
    if !candidate.is_odd() || candidate.bits() < 2 {
        return Ok(false);
    }
    for p in SMALL_PRIMES {
        if candidate.rem_u64(p) == 0 {
            // Divisible: prime only if the candidate *is* that small prime.
            return Ok(candidate.cmp_vartime(&Uint::from_u64(p)) == core::cmp::Ordering::Equal);
        }
    }

    // The candidate's Montgomery form, prepared where it lies, and wiped on
    // every return below.
    let mut modulus = Zeroizing::new(Modulus::BLANK);
    *modulus.value_mut() = *candidate;
    if !modulus.prepare() {
        return Ok(false);
    }
    let one = Uint::one();
    let mut n_minus_1 = Zeroizing::new(Uint::ZERO);
    *n_minus_1 = *candidate;
    n_minus_1.sub_assign(&one, limbs);

    // n - 1 = 2^s * d with d odd.
    let mut d = Zeroizing::new(Uint::ZERO);
    *d = *n_minus_1;
    let mut s = 0usize;
    while !d.is_odd() {
        d.shr1(limbs);
        s += 1;
    }
    let d_bits = d.bits();
    let wlen = candidate.bits();

    let mut base = Zeroizing::new(Uint::ZERO);
    let mut x = Zeroizing::new(Uint::ZERO);
    let mut next = Zeroizing::new(Uint::ZERO);
    for _ in 0..rounds {
        // Trial division established candidate >= 257, so [2, n - 2] is not empty.
        random_base_into(wlen, limbs, &n_minus_1, rng, &mut base)?;
        modulus.pow_into(&base, &d, d_bits, &mut x);
        if x.cmp_vartime(&one) == core::cmp::Ordering::Equal
            || x.cmp_vartime(&n_minus_1) == core::cmp::Ordering::Equal
        {
            continue;
        }

        let mut witnessed = false;
        for _ in 1..s {
            modulus.square_mod_into(&x, &mut next);
            *x = *next;
            if x.cmp_vartime(&n_minus_1) == core::cmp::Ordering::Equal {
                witnessed = true;
                break;
            }
        }
        if !witnessed {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Upper bound on redraws for one base. A draw is out of range with probability
/// at most about 1/2, so reaching this bound takes a broken RNG, and a broken RNG
/// is reported as an error rather than looped on.
const MAX_BASE_DRAWS: usize = 1024;

/// Draw a Miller-Rabin base `b` with `2 <= b <= w - 2` as FIPS 186-5 B.3.1
/// specifies: a string of `wlen` bits from the RBG, redrawn while `b <= 1` or
/// `b >= w - 1`. `n_minus_1` is `w - 1`, and `limbs` covers every value here.
///
/// The base is decoded into `out`, the caller's, and the draw and the two
/// differences that range-test it are wiped. A rejected draw is left in
/// `out` for the caller's wipe; an accepted one is the base.
fn random_base_into<R: RandomSource + ?Sized>(
    wlen: usize,
    limbs: usize,
    n_minus_1: &Uint,
    rng: &mut R,
    out: &mut Uint,
) -> Result<()> {
    let byte_len = wlen.div_ceil(8);
    let excess = byte_len * 8 - wlen;
    let two = Uint::from_u64(2);
    let mut buf = Zeroizing::new([0u8; MAX_BYTES]);
    let mut t = Zeroizing::new(Uint::ZERO);
    let mut u = Zeroizing::new(Uint::ZERO);
    for _ in 0..MAX_BASE_DRAWS {
        rng.fill(&mut buf[..byte_len])?;
        // Keep exactly `wlen` bits: the top byte's surplus bits are cleared.
        buf[0] &= 0xFFu8 >> excess;
        ensure!(
            out.set_be_bytes(&buf[..byte_len]),
            Internal,
            "base did not fit"
        );
        // Borrows, not comparisons: `below_two` is 1 when b < 2, and `below_top`
        // is 1 when b < w - 1. Out of range is b < 2 or b >= w - 1.
        *t = *out;
        let below_two = t.sub_assign(&two, limbs);
        *u = *out;
        let below_top = u.sub_assign(n_minus_1, limbs);
        let out_of_range =
            Choice::from_u8(below_two as u8).or(Choice::from_u8((1 - below_top) as u8));
        // The only branch on the draw: the retry decision.
        if out_of_range.unwrap_u8() == 0 {
            return Ok(());
        }
    }
    Err(ic_core::err!(
        Internal,
        "no in-range base after the draw bound"
    ))
}

/// Test-only access to the primality decision key generation makes, for the
/// Wycheproof primality vectors. Hidden from the docs and not API: it may change
/// or disappear in any release.
///
/// `candidate_be` is an unsigned big-endian integer; leading zero bytes are
/// ignored. The decision is the one key generation makes: trial division by
/// [`SMALL_PRIMES`], then [`KEYGEN_ROUNDS`] Miller-Rabin rounds with bases drawn
/// from `rng`. The one difference is that 2 is reported prime, since this is a
/// decision on integers and not on the odd candidates key generation draws.
///
/// The bases come from `rng`, so the result is deterministic exactly when the
/// caller's RNG is. The caller seeds it with a constant, which the Wycheproof test
/// does, so the test gives the same answer on every run. Taking the RNG as an
/// argument rather than seeding one here keeps `ic-drbg` out of this crate's
/// normal dependencies.
///
/// Returns `Some(true)` or `Some(false)` for every value that fits in
/// [`MAX_BYTES`] bytes, including zero and one, which are not prime. Returns
/// `None` when the value is wider than that (the fixed-width `Uint` cannot hold
/// it) or when `rng` fails: no decision is made in either case.
#[doc(hidden)]
pub fn probable_prime_be<R: RandomSource + ?Sized>(
    candidate_be: &[u8],
    rng: &mut R,
) -> Option<bool> {
    let start = candidate_be
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(candidate_be.len());
    let bytes = &candidate_be[start..];
    if bytes.len() > MAX_BYTES {
        return None;
    }
    if bytes.is_empty() {
        return Some(false);
    }
    // Decoded where it lies and wiped on return, as key generation's
    // candidates are.
    let mut candidate = Zeroizing::new(Uint::ZERO);
    if !candidate.set_be_bytes(bytes) {
        return None;
    }
    if candidate.cmp_vartime(&Uint::from_u64(2)) == core::cmp::Ordering::Equal {
        return Some(true);
    }
    let limbs = candidate.bits().div_ceil(64).max(1);
    is_probable_prime(&candidate, limbs, KEYGEN_ROUNDS, rng).ok()
}

/// Draw a random odd candidate of exactly `bits` bits.
///
/// The top two bits are set, which is what guarantees that a product of two
/// such primes has exactly `2 * bits` bits — otherwise the modulus could come
/// out a bit short.
///
/// The candidate is secret, rejected or not, so it is decoded into `out`, the
/// caller's to wipe, rather than returned, and the bytes it was drawn into
/// are wiped here.
fn random_candidate_into<R: RandomSource + ?Sized>(
    bits: usize,
    rng: &mut R,
    out: &mut Uint,
) -> Result<()> {
    let byte_len = bits / 8;
    let mut buf = Zeroizing::new([0u8; MAX_BYTES]);
    rng.fill(&mut buf[..byte_len])?;
    buf[0] |= 0xC0;
    buf[byte_len - 1] |= 0x01;
    ensure!(
        out.set_be_bytes(&buf[..byte_len]),
        Internal,
        "candidate did not fit"
    );
    Ok(())
}

/// Generate an RSA key pair of `bits` bits.
///
/// `bits` must be a multiple of 128 from 2048 to 8192: each prime is then a
/// whole number of 64-bit words, which the CRT path's reduction needs. Expect
/// this to take seconds at 2048 bits and minutes at 8192: the search tries on
/// the order of `ln(2^(bits/2))/2` candidates, most rejected by trial
/// division, and each survivor costs several modular exponentiations, which
/// grow with the cube of the prime's length.
///
/// The public exponent is always [`PUBLIC_EXPONENT`].
///
/// # Standards note
///
/// The private exponent is derived modulo `phi(n) = (p-1)(q-1)`. FIPS 186-5
/// B.3 specifies `lambda(n) = lcm(p-1, q-1)`, which yields a smaller `d`. Both
/// satisfy `m^(ed) = m mod n`, so signatures and ciphertexts interoperate
/// either way, but a validator would want the `lambda` form.
///
/// # Stack
///
/// With `std`, the stack below this function is overwritten on return
/// (`ic_core::stack_scrub`): the prime search leaves the candidates, the
/// Miller-Rabin powers and the CRT parameters in dead frames.
pub fn generate<R: RandomSource + ?Sized>(bits: usize, rng: &mut R) -> Result<RsaPrivateKey> {
    ic_core::module::operational()?;
    ensure!(
        (MIN_MODULUS_BITS..=MAX_MODULUS_BITS).contains(&bits) && bits.is_multiple_of(128),
        InvalidParameter,
        "rsa key size must be a multiple of 128 bits from 2048 to 8192"
    );
    // The key is built where `generate_unscrubbed` returns it, which is this
    // function's return place, and the scrub runs once it is there.
    let _scrub = KeygenScrub;
    generate_unscrubbed(bits, rng)
}

/// [`generate`] once `bits` is checked, without the scrub, built in place
/// ([`build_in_place`]). The modulus's capacity is chosen from its size,
/// which is public. Out of line, so that all of the search is below this
/// frame and below `generate`'s.
#[inline(never)]
fn generate_unscrubbed<R: RandomSource + ?Sized>(
    bits: usize,
    rng: &mut R,
) -> Result<RsaPrivateKey> {
    build_in_place(|key| {
        if bits <= STD_MODULUS_BITS {
            generate_in::<MAX_LIMBS, R>(key, bits, rng)
        } else {
            generate_in::<WIDE_LIMBS, R>(key, bits, rng)
        }
    })
}

/// [`generate`] into `key`, a [`RsaPrivateKey::blank`] key, with the modulus
/// at `O` words. Not inlined, for the reason [`from_primes_in`] is not.
///
/// The candidates are drawn into two values of this frame, wiped when it
/// returns, and the two accepted are copied into the key's own moduli, where
/// the rest of the key is derived from them
/// ([`RsaPrivateKey::derive_from_primes`]).
#[inline(never)]
fn generate_in<const O: usize, R: RandomSource + ?Sized>(
    key: &mut RsaPrivateKey,
    bits: usize,
    rng: &mut R,
) -> Result<()>
where
    Cap: Capacity<O>,
{
    let half = bits / 2;
    let half_limbs = half / 64;
    let rounds = KEYGEN_ROUNDS;
    let mut p = Zeroizing::new(Uint::ZERO);
    let mut q = Zeroizing::new(Uint::ZERO);

    // Bounded so a broken RNG cannot hang the caller.
    for _ in 0..(half * 40) {
        random_candidate_into(half, rng, &mut p)?;
        if !is_probable_prime(&p, half_limbs, rounds, rng)? {
            continue;
        }

        for _ in 0..(half * 40) {
            random_candidate_into(half, rng, &mut q)?;
            if q.cmp_vartime(&p) == core::cmp::Ordering::Equal {
                continue;
            }
            if !is_probable_prime(&q, half_limbs, rounds, rng)? {
                continue;
            }

            let n = mul_vartime::<MAX_LIMBS, O>(&p, &q, half_limbs, half_limbs);
            if n.bits() != bits {
                continue;
            }

            // The pair is usable when e is coprime to phi(n) = (p-1)(q-1), so
            // that d = e^-1 mod phi(n) exists. e is 65537, which is prime, so
            // that is when e divides neither p - 1 nor q - 1: when neither
            // prime is 1 modulo e. The rare pair that fails takes a new q.
            if p.rem_u64(PUBLIC_EXPONENT) == 1 || q.rem_u64(PUBLIC_EXPONENT) == 1 {
                continue;
            }

            // The primes into the key's own moduli, the larger first, as
            // `from_primes` orders them, and the rest of the key derived from
            // them there.
            let (larger, smaller) = if p.cmp_vartime(&q) == core::cmp::Ordering::Less {
                (&q, &p)
            } else {
                (&p, &q)
            };
            let crt = key.crt_mut()?;
            *crt.p.value_mut() = **larger;
            *crt.q.value_mut() = **smaller;
            key.derive_from_primes(PUBLIC_EXPONENT)?;
            #[cfg(not(feature = "std"))]
            rng.fill(&mut key.crt_mut()?.salt)?;
            let mut fresh = Zeroizing::new([0u8; BLINDING_FRESH]);
            rng.fill(&mut fresh[..])?;
            // FIPS 140-3 requires a pairwise consistency test on a generated
            // key pair before it is used. It runs here rather than being
            // offered as a separate function a caller has to know to invoke.
            // A failure means this module disagrees with itself, so it ends
            // the module and not only this call.
            return ic_core::module::conditional_self_test(pairwise_consistency(key, Some(&fresh)));
        }
    }

    Err(ic_core::err!(
        Internal,
        "rsa key generation did not converge"
    ))
}

/// The pairwise consistency test FIPS 140-3 requires on a generated key pair.
///
/// Applies the private operation to a fixed value and the public operation to
/// the result, and requires the original back. That is the whole content of
/// "these two halves are each other's inverse", and it is the check that
/// catches a keygen corrupted after the primality tests passed — a faulted
/// exponent, a mis-assembled CRT parameter, a bit flipped in memory.
///
/// It is not redundant with the per-operation CRT verification. That one proves
/// a single private operation was computed correctly; this proves the public
/// key published alongside it is the matching one. A key whose `d` does not
/// correspond to its `n` and `e` would pass the former on every operation and
/// still be useless, and the failure would appear at the far end as signatures
/// that never verify.
///
/// The test value is `2`, which is a valid input in `[0, n)` and is not a
/// fixed point of exponentiation the way `0` and `1` are. Those two satisfy
/// `m^(ed) = m` for *any* exponents at all, so a test using them would pass for
/// a completely broken key.
fn pairwise_consistency(key: &RsaPrivateKey, fresh: Option<&[u8; BLINDING_FRESH]>) -> Result<()> {
    if key.size() <= MAX_BYTES {
        pairwise_consistency_in::<MAX_BYTES>(key, fresh)
    } else {
        pairwise_consistency_in::<WIDE_BYTES>(key, fresh)
    }
}

/// [`pairwise_consistency`] with buffers of `B` bytes, at least the modulus;
/// not inlined, for the reason [`from_primes_in`] is not.
#[inline(never)]
fn pairwise_consistency_in<const B: usize>(
    key: &RsaPrivateKey,
    fresh: Option<&[u8; BLINDING_FRESH]>,
) -> Result<()> {
    let size = key.size();
    ensure!(size <= B, Internal, "rsa pairwise buffer");
    let mut m = [0u8; B];
    m[size - 1] = 2;

    let mut signed = [0u8; B];
    key.raw_private_fresh(&m[..size], &mut signed[..size], fresh)?;

    let mut recovered = [0u8; B];
    key.public_key()
        .raw_public(&signed[..size], &mut recovered[..size])?;

    let matched = ic_core::ct::verify(&m[..size], &recovered[..size]);
    signed.zeroize();
    recovered.zeroize();
    ensure!(
        matched,
        SelfTestFailed,
        "rsa key failed its pairwise consistency test; the key is withheld"
    );
    Ok(())
}

/// [`modinv_even_modulus_into`] returned by value, for the tests.
#[cfg(test)]
fn modinv_even_modulus<const L: usize>(
    a: &FixedUint<L>,
    m: &FixedUint<L>,
    limbs: usize,
) -> Option<FixedUint<L>> {
    let mut out = FixedUint::ZERO;
    modinv_even_modulus_into(a, m, limbs, &mut out).then_some(out)
}

/// Modular inverse of a small odd `a` modulo an even `m`, into `out`.
///
/// The binary extended GCD needs an odd modulus, which `phi(n)` never is. This
/// solves `a * d = 1 (mod m)` by inverting in the other direction: it finds
/// `t = m^-1 mod a` (a small modulus, since `a` is the public exponent) and
/// then reconstructs `d = (1 + m * (a - t)) / a` exactly.
///
/// The inverse is a secret -- `d`, `dP`, `dQ` -- and is built in `out` and
/// nowhere else: returned by value, as it once was, it was built in a local
/// and copied, and the local was left. `false`, with `out` zero, when there
/// is no inverse.
fn modinv_even_modulus_into<const L: usize>(
    a: &FixedUint<L>,
    m: &FixedUint<L>,
    limbs: usize,
    out: &mut FixedUint<L>,
) -> bool {
    *out = FixedUint::ZERO;
    // `a` is the public exponent and fits in a u64.
    let a_small = a.0[0];
    if a_small == 0 || a.bits() > 64 {
        return false;
    }
    let m_mod_a = m.rem_u64(a_small);
    if m_mod_a == 0 {
        return false; // not coprime
    }
    // t = m^-1 mod a, by extended Euclid on two small integers.
    let Some(t) = small_modinv(m_mod_a, a_small) else {
        return false;
    };
    // k = a - t, so that (1 + m*k) is divisible by a.
    let k = a_small - t;

    // d = (1 + m*k) / a, computed one word wider than the modulus: the
    // `limbs` words of `wide`, and `top` above them.
    //
    // `m * k` needs `limbs + 1` words, and a modulus that fills its capacity
    // -- 4096 bits at 64 words, 8192 at 128 -- leaves no word spare for it. It
    // was once computed at the capacity anyway: the multiply dropped its final
    // carry at full width and the addition and division then indexed past the
    // end, so `generate(4096)` panicked -- and a fix that only bounded those
    // loops would have returned a wrong `d` instead. The quotient itself
    // always fits: `k < a` makes `d < m`.
    let wide = out;
    let mut carry = 0u128;
    for (w, &limb) in wide.0[..limbs].iter_mut().zip(&m.0[..limbs]) {
        let s = (limb as u128) * (k as u128) + carry;
        *w = s as u64;
        carry = s >> 64;
    }
    let mut top = carry as u64;
    // + 1, carried through every word: no early exit on a secret.
    let mut carry = 1u128;
    for w in wide.0[..limbs].iter_mut() {
        let s = (*w as u128) + carry;
        *w = s as u64;
        carry = s >> 64;
    }
    top = top.wrapping_add(carry as u64);
    let mut rem = top as u128 % a_small as u128;
    top = (top as u128 / a_small as u128) as u64;
    for w in wide.0[..limbs].iter_mut().rev() {
        let cur = (rem << 64) | (*w as u128);
        *w = (cur / a_small as u128) as u64;
        rem = cur % a_small as u128;
    }
    let exact = rem == 0 && top == 0;
    if !exact {
        wide.zeroize();
    }
    exact
}

/// Whether the CRT parameters are usable, or are to be declined.
///
/// The CRT path reduces a full-width value modulo a half-width prime by
/// splitting it at the halfway word, which needs the prime to fill its top limb
/// and to be exactly half the modulus width. Primes from [`generate`] always
/// satisfy both, since the candidate search forces the top two bits. A prime
/// from elsewhere might not, and then the key falls back to the plain
/// exponentiation rather than taking a shortcut that does not hold.
///
/// Checked on the parameters where they lie, in the key: taken by value, as
/// they once were, each was a copy.
fn crt_usable(crt: &CrtParams, full_limbs: usize) -> bool {
    let (p, q) = (&crt.p, &crt.q);
    p.is_full_width() && q.is_full_width() && p.limbs() == q.limbs() && p.limbs() * 2 == full_limbs
}

/// Extended Euclid on two `u64`s.
fn small_modinv(a: u64, m: u64) -> Option<u64> {
    let (mut old_r, mut r) = (a as i128, m as i128);
    let (mut old_s, mut s) = (1i128, 0i128);
    while r != 0 {
        let q = old_r / r;
        (old_r, r) = (r, old_r - q * r);
        (old_s, s) = (s, old_s - q * s);
    }
    if old_r != 1 {
        return None;
    }
    Some(old_s.rem_euclid(m as i128) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uint::with_portable;
    use std::{println, vec};

    /// `e * d = 1 + m * k` for some `k < e`, checked in arithmetic one limb
    /// wider than `m` and independent of how `d` was computed.
    fn is_inverse_mod<const L: usize>(
        e: u64,
        d: &FixedUint<L>,
        m: &FixedUint<L>,
        limbs: usize,
    ) -> bool {
        let wide_mul = |x: &FixedUint<L>, y: u64| {
            let mut out = [0u64; WIDE_LIMBS + 1];
            let mut carry = 0u128;
            for (o, &limb) in out[..limbs].iter_mut().zip(&x.0[..limbs]) {
                let s = (limb as u128) * (y as u128) + carry;
                *o = s as u64;
                carry = s >> 64;
            }
            out[limbs] = carry as u64;
            out
        };
        let ed = wide_mul(d, e);
        (0..e).any(|k| {
            let mut mk = wide_mul(m, k);
            let mut c = 1u128;
            for w in mk[..=limbs].iter_mut() {
                let s = (*w as u128) + c;
                *w = s as u64;
                c = s >> 64;
            }
            mk == ed
        })
    }

    /// `d = e^-1 mod m` at every width a key can have, including the full
    /// 64 limbs of a 4096-bit modulus and the full 128 of an 8192-bit one.
    ///
    /// At 64 limbs the intermediate `1 + m * k` needs a 65th limb. It did not
    /// have one: `generate(4096)` and `from_primes` with 2048-bit primes both
    /// panicked indexing limb 64, and the multiply before them dropped its top
    /// carry without a word, so bounding the loop alone would have produced a
    /// wrong `d` rather than a panic. Reported from HyperMachine, which found
    /// it by generating a 4096-bit key.
    #[test]
    fn the_even_modulus_inverse_is_right_at_full_width() {
        fn at<const L: usize>(widths: &[usize]) -> usize {
            let e = 65537u64;
            let mut checked = 0;
            for &limbs in widths {
                checked += at_width::<L>(e, limbs);
            }
            checked
        }
        fn at_width<const L: usize>(e: u64, limbs: usize) -> usize {
            let mut checked = 0;
            for seed in [0x9e37_79b9_7f4a_7c15u64, 0x2545_f491_4f6c_dd1d] {
                let mut m = FixedUint::<L>::ZERO;
                let mut x = seed;
                for w in m.0[..limbs].iter_mut() {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    *w = x;
                }
                m.0[0] &= !1; // even, as phi and p - 1 are
                m.0[limbs - 1] |= 1 << 63; // full width
                if m.rem_u64(e) == 0 {
                    continue;
                }
                let d = modinv_even_modulus(&FixedUint::<L>::from_u64(e), &m, limbs)
                    .expect("coprime, so invertible");
                assert!(d.0[limbs..].iter().all(|&w| w == 0), "d wider than m");
                assert!(
                    is_inverse_mod(e, &d, &m, limbs),
                    "{limbs} limbs: e*d != 1 mod m"
                );
                checked += 1;
            }
            checked
        }
        let checked = at::<MAX_LIMBS>(&[16, 32, 48, 64]) + at::<WIDE_LIMBS>(&[65, 96, 128]);
        assert!(checked >= 10, "only {checked} widths checked");
    }

    /// A 4096-bit key, generated and used: HyperMachine's reproduction.
    ///
    /// Release builds only, because generating two 2048-bit primes in a debug
    /// build takes long enough to make the ordinary test run a chore. CI runs
    /// the whole suite a second time with `--release`, so this runs there on
    /// every push.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "slow in debug; runs under --release")]
    fn a_4096_bit_key_generates_signs_and_verifies() {
        let mut rng = ic_drbg::Rng::from_entropy(&[0x96u8; 32], b"rsa-4096").unwrap();
        let key = generate(4096, &mut rng).unwrap();
        assert_eq!(key.public_key().bits(), 4096);
        let mut sig = [0u8; 512];
        crate::pss::PssSha256::sign(&key, b"4096", &mut rng, &mut sig).unwrap();
        crate::pss::PssSha256::verify(key.public_key(), b"4096", &sig).unwrap();
        sig[100] ^= 1;
        assert!(crate::pss::PssSha256::verify(key.public_key(), b"4096", &sig).is_err());
    }

    /// Everything a generated key of `bits` bits must satisfy, checked against
    /// the rules rather than against stored values (no published vectors
    /// exist for key generation at these sizes; see docs/FIPS.md):
    ///
    /// - `n` has exactly `bits` bits and is `p q`; `e` is 65537;
    /// - `p` and `q` are distinct and of exactly `bits / 2` bits with the top
    ///   two set, which puts each above `sqrt(2) 2^(bits/2 - 1)` (FIPS 186-5
    ///   A.1.3) and is what makes the product the full length;
    /// - `e d = 1 mod (p-1)(q-1)`, hence also mod `lambda(n)`, by a check
    ///   ([`is_inverse_mod`]) independent of how `d` was found, and `d` is
    ///   below `(p-1)(q-1)`;
    /// - `e dP = 1 mod p-1`, `e dQ = 1 mod q-1`, `q qInv = 1 mod p`;
    /// - the CRT path and the plain exponentiation by `d` agree, and the
    ///   public operation inverts both;
    /// - the key rebuilds bit for bit from its primes;
    /// - PSS and PKCS#1 v1.5 signatures verify, and fail when altered;
    ///   OAEP round-trips its longest message.
    fn assert_sound<const O: usize>(key: &RsaPrivateKey, bits: usize)
    where
        Cap: Capacity<O>,
    {
        use std::vec;
        let e = PUBLIC_EXPONENT;
        let (size, half, half_limbs) = (bits / 8, bits / 16, bits / 128);
        assert_eq!(key.public_key().bits(), bits);
        assert_eq!(key.size(), size);
        assert_eq!(key.public_key().exponent(), e);
        assert!(key.uses_crt());

        let (mut p, mut q) = (vec![0u8; half], vec![0u8; half]);
        key.prime_bytes(&mut p, &mut q).unwrap();
        let (pu, qu) = (
            Uint::from_be_bytes(&p).unwrap(),
            Uint::from_be_bytes(&q).unwrap(),
        );
        for x in [&pu, &qu] {
            assert_eq!(x.bits(), bits / 2, "{bits}: prime length");
            assert_eq!(x.bit(bits / 2 - 2), 1, "{bits}: second bit of a prime");
        }
        assert_ne!(pu, qu);

        let mut n = vec![0u8; size];
        key.public_key().modulus_bytes(&mut n).unwrap();
        let product: FixedUint<O> = mul_vartime(&pu, &qu, half_limbs, half_limbs);
        let mut product_bytes = vec![0u8; size];
        product.to_be_bytes(&mut product_bytes);
        assert_eq!(product_bytes, n, "{bits}: n = p q");

        let one = Uint::one();
        let (mut p1, mut q1) = (pu, qu);
        p1.sub_assign(&one, half_limbs);
        q1.sub_assign(&one, half_limbs);
        let phi: FixedUint<O> = mul_vartime(&p1, &q1, half_limbs, half_limbs);
        let mut d = vec![0u8; size];
        key.exponent_bytes(&mut d).unwrap();
        let du = FixedUint::<O>::from_be_bytes(&d).unwrap();
        assert_eq!(
            du.cmp_vartime(&phi),
            core::cmp::Ordering::Less,
            "{bits}: d < phi"
        );
        assert!(
            is_inverse_mod(e, &du, &phi, 2 * half_limbs),
            "{bits}: e d = 1 mod phi"
        );

        let (mut dp, mut dq, mut qinv) = (vec![0u8; half], vec![0u8; half], vec![0u8; half]);
        key.crt_exponent_bytes(&mut dp, &mut dq, &mut qinv).unwrap();
        let dpu = Uint::from_be_bytes(&dp).unwrap();
        let dqu = Uint::from_be_bytes(&dq).unwrap();
        assert!(
            is_inverse_mod(e, &dpu, &p1, half_limbs),
            "{bits}: e dP = 1 mod p-1"
        );
        assert!(
            is_inverse_mod(e, &dqu, &q1, half_limbs),
            "{bits}: e dQ = 1 mod q-1"
        );
        let p_mod = Modulus::new(pu).unwrap();
        let qinv_u = Uint::from_be_bytes(&qinv).unwrap();
        assert_eq!(
            p_mod.mul_mod(&qinv_u, &p_mod.reduce_once(&qu)),
            one,
            "{bits}: q qInv"
        );

        let plain = RsaPrivateKey::from_components(&n, e, &d).unwrap();
        assert!(!plain.uses_crt());
        for seed in [0x01u8, 0x7f] {
            let mut message = vec![seed; size];
            message[0] = 0;
            let (mut via_crt, mut via_plain) = (vec![0u8; size], vec![0u8; size]);
            key.raw_private(&message, &mut via_crt).unwrap();
            plain.raw_private(&message, &mut via_plain).unwrap();
            assert_eq!(via_crt, via_plain, "{bits}: CRT against plain");
            let mut back = vec![0u8; size];
            key.public_key().raw_public(&via_crt, &mut back).unwrap();
            assert_eq!(back, message, "{bits}: public inverts private");
        }

        let rebuilt = RsaPrivateKey::from_primes(&p, &q, e).unwrap();
        let (mut n2, mut d2) = (vec![0u8; size], vec![0u8; size]);
        rebuilt.public_key().modulus_bytes(&mut n2).unwrap();
        rebuilt.exponent_bytes(&mut d2).unwrap();
        assert_eq!((n2, d2), (n, d), "{bits}: rebuilt from the primes");

        let mut rng = ic_drbg::Rng::from_entropy(&[0x5bu8; 32], b"sound").unwrap();
        let mut sig = vec![0u8; size];
        crate::pss::PssSha256::sign(key, b"sound", &mut rng, &mut sig).unwrap();
        crate::pss::PssSha256::verify(key.public_key(), b"sound", &sig).unwrap();
        sig[size / 2] ^= 1;
        assert!(crate::pss::PssSha256::verify(key.public_key(), b"sound", &sig).is_err());
        crate::pkcs1::Pkcs1Sha512::sign(key, b"sound", &mut sig).unwrap();
        crate::pkcs1::Pkcs1Sha512::verify(key.public_key(), b"sound", &sig).unwrap();
        assert!(crate::pkcs1::Pkcs1Sha512::verify(key.public_key(), b"sounds", &sig).is_err());
        let max = crate::oaep::OaepSha256::max_message_len(size);
        let message = vec![0xa5u8; max];
        let mut ct = vec![0u8; size];
        crate::oaep::OaepSha256::encrypt(key.public_key(), &message, b"", &mut rng, &mut ct)
            .unwrap();
        let mut pt = vec![0u8; max];
        let len = crate::oaep::OaepSha256::decrypt(key, &ct, b"", &mut pt).unwrap();
        assert_eq!(&pt[..len], &message[..], "{bits}: OAEP");
    }

    /// 2176 bits: 2048 + 128, the smallest size the 128-bit steps add. Its
    /// primes are 17 words, a width no fixed kernel takes -- not a multiple of
    /// four for ADX nor one of IFMA's -- so the CRT halves run the portable
    /// product, and the modulus is 34 words. Cheap enough for debug builds.
    #[test]
    fn a_2176_bit_key_is_sound() {
        let mut rng = ic_drbg::Rng::from_entropy(&[0x21u8; 32], b"rsa-2176").unwrap();
        let key = generate(2176, &mut rng).unwrap();
        assert_sound::<MAX_LIMBS>(&key, 2176);
    }

    /// 3200 and 4224 bits: either side of the line between the capacities,
    /// 3200 at 64 words with 25-word primes, 4224 the narrowest key at 128
    /// words, with a 66-word modulus and 33-word primes.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "slow in debug; runs under --release")]
    fn keys_either_side_of_the_capacity_line_are_sound() {
        let mut rng = ic_drbg::Rng::from_entropy(&[0x42u8; 32], b"rsa-4224").unwrap();
        let key = generate(3200, &mut rng).unwrap();
        assert_sound::<MAX_LIMBS>(&key, 3200);
        let key = generate(4224, &mut rng).unwrap();
        assert_sound::<WIDE_LIMBS>(&key, 4224);
    }

    /// RSA-6144: primes of 3072 bits, 48 words, on the ADX product.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "slow in debug; runs under --release")]
    fn a_6144_bit_key_is_sound() {
        let mut rng = ic_drbg::Rng::from_entropy(&[0x61u8; 32], b"rsa-6144").unwrap();
        let key = generate(6144, &mut rng).unwrap();
        assert_sound::<WIDE_LIMBS>(&key, 6144);
    }

    /// RSA-8192: primes of 4096 bits, which fill the 64-word capacity -- the
    /// case `invert_vartime` once declined -- and a modulus that fills the
    /// 128-word one.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "slow in debug; runs under --release")]
    fn an_8192_bit_key_is_sound() {
        let mut rng = ic_drbg::Rng::from_entropy(&[0x81u8; 32], b"rsa-8192").unwrap();
        let key = generate(8192, &mut rng).unwrap();
        assert_sound::<WIDE_LIMBS>(&key, 8192);
    }

    /// A wide key whose modulus is not a whole number of words: 4112 bits,
    /// 64 words and a quarter, so the top word is partly empty and the key is
    /// at the 128-word capacity by 16 bits. Its primes are 2056 bits, which
    /// [`generate`] does not make and [`RsaPrivateKey::from_primes`] declines,
    /// so the key is built from `n`, `e` and `d` and takes the plain path.
    /// The primes are found here with the generator's own candidate search and
    /// primality test, and `d` with its own inversion.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "slow in debug; runs under --release")]
    fn a_wide_modulus_with_a_partial_top_word_works() {
        use std::vec;
        let mut rng = ic_drbg::Rng::from_entropy(&[0x41u8; 32], b"rsa-4112").unwrap();
        let mut prime = || loop {
            let mut c = Uint::ZERO;
            random_candidate_into(2056, &mut rng, &mut c).unwrap();
            if c.rem_u64(PUBLIC_EXPONENT) != 1
                && is_probable_prime(&c, 33, KEYGEN_ROUNDS, &mut rng).unwrap()
            {
                break c;
            }
        };
        let (p, q) = (prime(), prime());
        let n: WideUint = mul_vartime(&p, &q, 33, 33);
        assert_eq!(n.bits(), 4112);
        let one = Uint::one();
        let (mut p1, mut q1) = (p, q);
        p1.sub_assign(&one, 33);
        q1.sub_assign(&one, 33);
        let phi: WideUint = mul_vartime(&p1, &q1, 33, 33);
        let d = modinv_even_modulus(&WideUint::from_u64(PUBLIC_EXPONENT), &phi, 65).unwrap();
        let (mut n_bytes, mut d_bytes) = (vec![0u8; 514], vec![0u8; 514]);
        n.to_be_bytes(&mut n_bytes);
        d.to_be_bytes(&mut d_bytes);

        let key = RsaPrivateKey::from_components(&n_bytes, PUBLIC_EXPONENT, &d_bytes).unwrap();
        assert_eq!((key.size(), key.public_key().bits()), (514, 4112));
        let mut message = vec![0x3cu8; 514];
        message[0] = 0;
        let (mut c, mut back) = (vec![0u8; 514], vec![0u8; 514]);
        key.public_key().raw_public(&message, &mut c).unwrap();
        key.raw_private(&c, &mut back).unwrap();
        assert_eq!(back, message);
        let mut sig = vec![0u8; 514];
        crate::pss::PssSha384::sign(&key, b"4112", &mut rng, &mut sig).unwrap();
        crate::pss::PssSha384::verify(key.public_key(), b"4112", &sig).unwrap();
        crate::pkcs1::Pkcs1Sha256::sign(&key, b"4112", &mut sig).unwrap();
        crate::pkcs1::Pkcs1Sha256::verify(key.public_key(), b"4112", &sig).unwrap();

        let mut p_bytes = vec![0u8; 257];
        let mut q_bytes = vec![0u8; 257];
        p.to_be_bytes(&mut p_bytes);
        q.to_be_bytes(&mut q_bytes);
        assert!(RsaPrivateKey::from_primes(&p_bytes, &q_bytes, PUBLIC_EXPONENT).is_err());
    }

    /// The pairwise consistency test must reject a key whose halves disagree.
    ///
    /// Built by taking a real key and replacing `d` with a value that is not
    /// the inverse of `e`. Every structural check still passes -- the modulus
    /// is the right size, the exponent is right, nothing is malformed -- and
    /// only applying both operations in turn reveals it. That is the failure
    /// mode the test exists for, and it would otherwise surface at the far end
    /// as signatures nobody can verify.
    #[test]
    fn the_pairwise_consistency_test_rejects_a_mismatched_key() {
        let good = crate::testkey::test_private_key();
        let size = good.size();
        let mut n = vec![0u8; size];
        good.public_key().modulus_bytes(&mut n).unwrap();
        let mut d = vec![0u8; size];
        good.exponent_bytes(&mut d).unwrap();

        // The genuine key passes, including when rebuilt from its components
        // (which takes the non-CRT path, so both paths are covered).
        pairwise_consistency(&good, None).expect("a real key must pass");
        let rebuilt = RsaPrivateKey::from_components(&n, good.public_key().exponent(), &d).unwrap();
        pairwise_consistency(&rebuilt, None).expect("the rebuilt key must pass too");

        // Disturb d, leaving every structural property intact.
        let last = d.len() - 1;
        d[last] ^= 0x02;
        let bad = RsaPrivateKey::from_components(&n, good.public_key().exponent(), &d).unwrap();
        assert!(
            pairwise_consistency(&bad, None).is_err(),
            "a key whose d does not match e passed the consistency test"
        );
    }

    #[test]
    fn small_modular_inverse() {
        assert_eq!(small_modinv(3, 7), Some(5)); // 3*5 = 15 = 1 mod 7
        assert_eq!(
            small_modinv(65537, 11),
            Some(small_modinv(65537 % 11, 11).unwrap())
        );
        assert_eq!(small_modinv(2, 4), None, "not coprime");
    }

    #[test]
    fn full_multiply_matches_u128() {
        let a = Uint::from_u64(0xffff_ffff_ffff_fffb);
        let b = Uint::from_u64(0xffff_ffff_ffff_fff9);
        let p: Uint = mul_vartime(&a, &b, 1, 1);
        let want = (a.0[0] as u128) * (b.0[0] as u128);
        assert_eq!(p.0[0], want as u64);
        assert_eq!(p.0[1], (want >> 64) as u64);
    }

    /// Hands out scripted byte strings, one per `fill`, so a test can dictate the
    /// bases the Miller-Rabin test draws.
    struct Scripted<'a> {
        chunks: &'a [&'a [u8]],
        next: usize,
    }

    impl RandomSource for Scripted<'_> {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            let chunk = self.chunks[self.next];
            self.next += 1;
            out.copy_from_slice(&chunk[..out.len()]);
            Ok(())
        }
    }

    /// An RNG that always fails: the test refuses to decide, rather than panicking.
    struct Broken;

    impl RandomSource for Broken {
        fn fill(&mut self, _out: &mut [u8]) -> Result<()> {
            Err(ic_core::err!(Internal, "broken rng"))
        }
    }

    /// FIPS 186-5 B.3.1: a base is redrawn while it is 0, 1, or at least `w - 1`.
    /// For w = 257 (wlen 9, so the top byte keeps one bit), the script gives 0
    /// (redrawn), 1 (redrawn), 0xffff masked to 0x1ff = 511 (redrawn, since
    /// 511 >= w - 1 = 256), then 0x00fe = 254 (taken). The rule fixes which draw
    /// is taken; the script is the only input.
    #[test]
    fn random_base_redraws_out_of_range_values() {
        let w_minus_1 = Uint::from_u64(256);
        let script: [&[u8]; 4] = [&[0x00, 0x00], &[0x00, 0x01], &[0xff, 0xff], &[0x00, 0xfe]];
        let mut rng = Scripted {
            chunks: &script,
            next: 0,
        };
        let mut base = Uint::ZERO;
        random_base_into(9, 1, &w_minus_1, &mut rng, &mut base).unwrap();
        assert_eq!(base.0[0], 254, "first in-range draw is taken");
        assert_eq!(rng.next, 4, "each out-of-range draw consumed one fill");
    }

    #[test]
    fn primality_recognizes_known_values() {
        let mut rng = ic_drbg::Rng::from_entropy(&[0xa1u8; 32], b"known values").unwrap();
        for p in [3u64, 5, 7, 65537, 2_147_483_647, 1_000_000_007] {
            assert!(
                is_probable_prime(&Uint::from_u64(p), 1, 8, &mut rng).unwrap(),
                "{p} is prime"
            );
        }
        for c in [9u64, 15, 21, 65535, 2_147_483_645, 1_000_000_009 * 3] {
            assert!(
                !is_probable_prime(&Uint::from_u64(c), 1, 8, &mut rng).unwrap(),
                "{c} is composite"
            );
        }
    }

    /// Every input the test-only entry point can get: none may panic or hang,
    /// and the wide value is refused as undecidable rather than as composite.
    #[test]
    fn probable_prime_be_handles_edge_inputs() {
        let mut rng = ic_drbg::Rng::from_entropy(&[0xa2u8; 32], b"edge inputs").unwrap();
        assert_eq!(
            probable_prime_be(&[], &mut rng),
            Some(false),
            "empty is zero"
        );
        assert_eq!(probable_prime_be(&[0, 0], &mut rng), Some(false), "zero");
        assert_eq!(probable_prime_be(&[1], &mut rng), Some(false), "one");
        assert_eq!(probable_prime_be(&[0, 0, 2], &mut rng), Some(true), "two");
        assert_eq!(probable_prime_be(&[4], &mut rng), Some(false), "four");
        assert_eq!(
            probable_prime_be(&[0, 0, 0, 13], &mut rng),
            Some(true),
            "leading zeros"
        );
        assert_eq!(probable_prime_be(&[0x3f], &mut rng), Some(false), "63");
        let wide = [0x01u8; MAX_BYTES + 1];
        assert_eq!(
            probable_prime_be(&wide, &mut rng),
            None,
            "wider than the capacity"
        );
        let mut zero_padded = [0u8; MAX_BYTES + 1];
        zero_padded[MAX_BYTES] = 7;
        assert_eq!(
            probable_prime_be(&zero_padded, &mut rng),
            Some(true),
            "leading zeros do not count toward the capacity"
        );
    }

    /// A value that reaches Miller-Rabin and cannot draw a base gives no decision,
    /// not a wrong one.
    #[test]
    fn probable_prime_be_refuses_when_the_rng_fails() {
        let candidate = [0x01u8, 0x00, 0x01]; // 65537, past trial division
        assert_eq!(probable_prime_be(&candidate, &mut Broken), None);
    }

    /// A Carmichael number passes a naive Fermat test but must fail
    /// Miller-Rabin, which is the whole reason for using the latter.
    #[test]
    fn primality_rejects_carmichael_numbers() {
        let mut rng = ic_drbg::Rng::from_entropy(&[0xa3u8; 32], b"carmichael").unwrap();
        for c in [561u64, 1105, 1729, 2465, 6601, 8911, 41041, 62745] {
            assert!(
                !is_probable_prime(&Uint::from_u64(c), 1, 8, &mut rng).unwrap(),
                "{c} is a Carmichael number, not a prime"
            );
        }
    }

    #[test]
    fn generation_rejects_unsupported_sizes() {
        let mut rng = ic_drbg::Rng::from_entropy(&[0x33u8; 32], b"sizes").unwrap();
        // Below the minimum, above the maximum, and in range but not a
        // multiple of 128 -- 2112 and 4160 are whole words, and still refused,
        // since their primes would not be.
        for bits in [
            512usize, 1024, 2047, 2049, 2112, 4160, 8191, 8193, 8320, 16384,
        ] {
            assert!(generate(bits, &mut rng).is_err(), "{bits} bits");
        }
    }

    /// The one property that matters for a generated key: it is a working RSA
    /// key, meaning `(m^e)^d = m (mod n)`. That holds only if `p` and `q` really
    /// are prime and `d` really is the inverse of `e` modulo `phi(n)`, so a
    /// broken primality test or a broken inversion shows up here.
    ///
    /// This generates three 2048-bit keys, which costs a couple of seconds even
    /// in a debug build — worth paying on every run for the only test that
    /// exercises key generation end to end.
    #[test]
    fn generated_keys_satisfy_the_rsa_identity() {
        let mut rng = ic_drbg::Rng::from_entropy(&[0x44u8; 32], b"generate").unwrap();
        let key = generate(2048, &mut rng).unwrap();
        assert_eq!(key.public_key().bits(), 2048);
        assert_eq!(key.size(), 256);

        for seed in [1u8, 0x5a, 0xfe] {
            let mut message = [seed; 256];
            message[0] = 0;
            let mut encrypted = [0u8; 256];
            key.public_key()
                .raw_public(&message, &mut encrypted)
                .unwrap();
            let mut recovered = [0u8; 256];
            key.raw_private(&encrypted, &mut recovered).unwrap();
            assert_eq!(recovered, message, "seed {seed}");
        }

        // Two generations from different seeds must not collide.
        let mut other_rng = ic_drbg::Rng::from_entropy(&[0x55u8; 32], b"generate").unwrap();
        let other = generate(2048, &mut other_rng).unwrap();
        let mut a = [0u8; 256];
        let mut b = [0u8; 256];
        key.public_key().modulus_bytes(&mut a).unwrap();
        other.public_key().modulus_bytes(&mut b).unwrap();
        assert_ne!(a, b, "distinct seeds give distinct keys");
    }

    /// The strongest oracle available for the CRT path: the same key, both
    /// ways, must produce identical output. The plain path is already checked
    /// against a naive reference in `uint`, so agreement here transfers that
    /// evidence to the fast path.
    #[test]
    fn the_crt_path_agrees_with_the_plain_path() {
        let mut rng = ic_drbg::Rng::from_entropy(&[0x66u8; 32], b"crt-diff").unwrap();
        let crt_key = generate(2048, &mut rng).unwrap();
        assert!(crt_key.uses_crt(), "a generated key carries its primes");

        // The same key without the primes, which forces the slow path.
        let mut n = [0u8; 256];
        crt_key.public_key().modulus_bytes(&mut n).unwrap();
        let mut d = [0u8; 256];
        crt_key.exponent_bytes(&mut d).unwrap();
        let plain_key = RsaPrivateKey::from_components(&n, PUBLIC_EXPONENT, &d).unwrap();
        assert!(!plain_key.uses_crt());

        for seed in [0u8, 1, 2, 0x5a, 0x7f, 0x80, 0xfe] {
            let mut message = [seed; 256];
            message[0] = 0; // keep it below the modulus

            let mut via_crt = [0u8; 256];
            crt_key.raw_private(&message, &mut via_crt).unwrap();
            let mut via_plain = [0u8; 256];
            plain_key.raw_private(&message, &mut via_plain).unwrap();
            assert_eq!(via_crt, via_plain, "seed {seed}");

            // And both invert under the public operation.
            let mut back = [0u8; 256];
            crt_key
                .public_key()
                .raw_public(&via_crt, &mut back)
                .unwrap();
            assert_eq!(back, message, "seed {seed}");
        }
    }

    /// A fault in one half of the CRT pair -- here a flipped bit of `dp` --
    /// is caught by the check against the public exponent: the operation
    /// fails, and nothing is written to the output.
    #[test]
    fn the_crt_check_withholds_a_faulted_result() {
        let mut rng = ic_drbg::Rng::from_entropy(&[0x67u8; 32], b"crt-fault").unwrap();
        let mut key = generate(2048, &mut rng).unwrap();
        let mut message = [0x5au8; 256];
        message[0] = 0;
        let mut good = [0u8; 256];
        key.raw_private(&message, &mut good).unwrap();
        match &mut key.secret {
            Secret::Crt(crt) => crt.dp.0[0] ^= 2,
            Secret::Plain(_) => panic!("a generated key carries its primes"),
        }
        let mut faulted = [0xa5u8; 256];
        let err = key.raw_private(&message, &mut faulted).unwrap_err();
        assert_eq!(err.kind(), ic_core::ErrorKind::Internal);
        assert!(
            faulted.iter().all(|&b| b == 0xa5),
            "a withheld result was written"
        );
    }

    /// `from_primes` must reproduce a key bit for bit from its factors alone.
    #[test]
    fn a_key_can_be_rebuilt_from_its_primes() {
        let mut rng = ic_drbg::Rng::from_entropy(&[0x77u8; 32], b"from-primes").unwrap();
        let original = generate(2048, &mut rng).unwrap();

        let mut p = [0u8; 128];
        let mut q = [0u8; 128];
        original.prime_bytes(&mut p, &mut q).unwrap();
        let rebuilt = RsaPrivateKey::from_primes(&p, &q, PUBLIC_EXPONENT).unwrap();

        let mut a = [0u8; 256];
        original.public_key().modulus_bytes(&mut a).unwrap();
        let mut b = [0u8; 256];
        rebuilt.public_key().modulus_bytes(&mut b).unwrap();
        assert_eq!(a, b, "same modulus");

        let mut da = [0u8; 256];
        original.exponent_bytes(&mut da).unwrap();
        let mut db = [0u8; 256];
        rebuilt.exponent_bytes(&mut db).unwrap();
        assert_eq!(da, db, "same private exponent");

        // n = p * q, checked against the modulus the key reports.
        let p_uint = Uint::from_be_bytes(&p).unwrap();
        let q_uint = Uint::from_be_bytes(&q).unwrap();
        let product: Uint = mul_vartime(&p_uint, &q_uint, 16, 16);
        let mut product_bytes = [0u8; 256];
        product.to_be_bytes(&mut product_bytes);
        assert_eq!(product_bytes, a, "n is the product of the primes");
    }

    /// The CRT exponents must satisfy their defining congruences.
    #[test]
    fn the_crt_exponents_satisfy_their_congruences() {
        let mut rng = ic_drbg::Rng::from_entropy(&[0x88u8; 32], b"crt-params").unwrap();
        let key = generate(2048, &mut rng).unwrap();

        let mut p = [0u8; 128];
        let mut q = [0u8; 128];
        key.prime_bytes(&mut p, &mut q).unwrap();
        let mut dp = [0u8; 128];
        let mut dq = [0u8; 128];
        let mut qinv = [0u8; 128];
        key.crt_exponent_bytes(&mut dp, &mut dq, &mut qinv).unwrap();

        let p_uint = Uint::from_be_bytes(&p).unwrap();
        let q_uint = Uint::from_be_bytes(&q).unwrap();
        let one = Uint::one();

        // e * dP = 1 mod (p - 1), and likewise for q.
        for (prime, exponent, name) in [(p_uint, dp, "p"), (q_uint, dq, "q")] {
            let mut minus_one = prime;
            minus_one.sub_assign(&one, 16);
            // p-1 is even, so use the same inversion the derivation used and
            // check it lands on the same value.
            let recomputed =
                modinv_even_modulus(&Uint::from_u64(PUBLIC_EXPONENT), &minus_one, 16).unwrap();
            let mut expected = [0u8; 128];
            recomputed.to_be_bytes(&mut expected);
            assert_eq!(expected, exponent, "e^-1 mod ({name} - 1)");
        }

        // qInv * q = 1 mod p.
        let p_mod = Modulus::new(p_uint).unwrap();
        let qinv_uint = Uint::from_be_bytes(&qinv).unwrap();
        let product = p_mod.mul_mod(&qinv_uint, &p_mod.reduce_once(&q_uint));
        assert_eq!(product, one, "q * q^-1 = 1 mod p");
    }

    /// A key without its primes still works; it simply takes the slow path and
    /// says so rather than pretending to have parameters it does not.
    #[test]
    fn a_key_without_primes_declines_the_crt_accessors() {
        let mut n = [0u8; 256];
        n[0] = 0x80;
        n[255] = 1;
        let mut d = [0u8; 256];
        d[255] = 3;
        let key = RsaPrivateKey::from_components(&n, 65537, &d).unwrap();
        assert!(!key.uses_crt());

        let mut p = [0u8; 128];
        let mut q = [0u8; 128];
        assert!(key.prime_bytes(&mut p, &mut q).is_err());
        let mut a = [0u8; 128];
        let mut b = [0u8; 128];
        let mut c = [0u8; 128];
        assert!(key.crt_exponent_bytes(&mut a, &mut b, &mut c).is_err());
    }

    #[test]
    fn from_primes_validates_its_inputs() {
        let p = [0xc1u8; 128];
        assert!(
            RsaPrivateKey::from_primes(&p, &p, 65537).is_err(),
            "the primes must differ"
        );
        let short = [0xc1u8; 64];
        assert!(
            RsaPrivateKey::from_primes(&p, &short, 65537).is_err(),
            "the primes must be the same size"
        );
        assert!(
            RsaPrivateKey::from_primes(&p, &p, 4).is_err(),
            "the exponent must be odd"
        );
    }

    /// Report the actual CRT speedup rather than asserting a claimed one.
    ///
    /// Ignored, because a timing assertion on a shared machine is a flaky test.
    /// Run it with `--release -- --ignored --nocapture` when the number in the
    /// documentation needs checking.
    #[test]
    #[ignore = "timing; run manually with --release"]
    fn report_the_crt_speedup() {
        use std::time::Instant;

        let mut rng = ic_drbg::Rng::from_entropy(&[0x99u8; 32], b"bench").unwrap();
        let crt_key = generate(2048, &mut rng).unwrap();
        let mut n = [0u8; 256];
        crt_key.public_key().modulus_bytes(&mut n).unwrap();
        let mut d = [0u8; 256];
        crt_key.exponent_bytes(&mut d).unwrap();
        let plain_key = RsaPrivateKey::from_components(&n, PUBLIC_EXPONENT, &d).unwrap();

        let mut message = [0x5au8; 256];
        message[0] = 0;
        let mut out = [0u8; 256];
        let rounds = 20;

        let start = Instant::now();
        for _ in 0..rounds {
            crt_key.raw_private(&message, &mut out).unwrap();
        }
        let with_crt = start.elapsed();

        let start = Instant::now();
        for _ in 0..rounds {
            plain_key.raw_private(&message, &mut out).unwrap();
        }
        let without = start.elapsed();

        println!(
            "2048-bit private operation: {:?} with CRT, {:?} without, {:.2}x",
            with_crt / rounds,
            without / rounds,
            without.as_secs_f64() / with_crt.as_secs_f64()
        );
    }

    #[test]
    fn public_key_validates_its_parameters() {
        let mut n = [0u8; 256];
        n[0] = 0x80;
        n[255] = 1;
        assert!(RsaPublicKey::from_components(&n, 65537).is_ok());
        assert!(
            RsaPublicKey::from_components(&n, 4).is_err(),
            "even exponent"
        );
        assert!(
            RsaPublicKey::from_components(&n, 1).is_err(),
            "exponent too small"
        );

        // Too small a modulus.
        let mut small = [0u8; 128];
        small[0] = 0x80;
        small[127] = 1;
        assert!(RsaPublicKey::from_components(&small, 65537).is_err());

        // Even modulus.
        let mut even = [0u8; 256];
        even[0] = 0x80;
        assert!(RsaPublicKey::from_components(&even, 65537).is_err());

        // Any length from 2048 to 8192 bits, either side of the line between
        // the capacities and at both ends, with and without leading zeros.
        for bits in [2048usize, 2049, 4095, 4096, 4097, 4160, 6001, 8191, 8192] {
            let size = bits.div_ceil(8);
            let mut n = std::vec![0x5au8; size + 2];
            n[0] = 0;
            n[1] = 0;
            n[2] = 1 << ((bits - 1) % 8);
            n[size + 1] |= 1;
            let key = RsaPublicKey::from_components(&n, 65537).unwrap();
            assert_eq!((key.bits(), key.size()), (bits, size), "{bits} bits");
            let mut out = std::vec![0u8; size];
            key.modulus_bytes(&mut out).unwrap();
            assert_eq!(out, n[2..], "{bits} bits: modulus round trip");
        }
        for bits in [2047usize, 8193, 8200] {
            let size = bits.div_ceil(8);
            let mut n = std::vec![0x5au8; size];
            n[0] = 1 << ((bits - 1) % 8);
            n[size - 1] |= 1;
            assert!(
                RsaPublicKey::from_components(&n, 65537).is_err(),
                "{bits} bits"
            );
        }
    }

    /// The public key keeps the footprint it had at 4096 bits: a wide
    /// modulus is held as its value alone, not prepared (see
    /// [`PublicModulus`]).
    #[test]
    fn key_sizes_do_not_grow_with_the_maximum() {
        assert!(core::mem::size_of::<RsaPublicKey>() <= 1056);
        assert!(core::mem::size_of::<RsaPrivateKey>() <= 5 * 1024);
    }

    std::thread_local! {
        /// `kP` and `kQ` of the last CRT private operation on this thread.
        pub(super) static LAST_BLINDING: core::cell::Cell<[u64; 2]> =
            const { core::cell::Cell::new([0; 2]) };
    }

    std::thread_local! {
        /// What the last CRT private operation on this thread had of the
        /// caller's randomness.
        pub(super) static LAST_FRESH: core::cell::Cell<Option<[u8; BLINDING_FRESH]>> =
            const { core::cell::Cell::new(None) };
    }

    fn last_blinding() -> [u64; 2] {
        LAST_BLINDING.with(|last| last.get())
    }

    fn last_fresh() -> Option<[u8; BLINDING_FRESH]> {
        LAST_FRESH.with(|last| last.get())
    }

    /// The exponents the exponentiations of a private operation were given
    /// are `dP + kP (p - 1)` and `dQ + kQ (q - 1)`, with the factors that
    /// operation derived, neither of them zero, and of `bits(p) + 64` bits:
    /// on the backend this CPU takes (IFMA, where it has it) and on the
    /// portable 64-bit Montgomery path. Recorded where the exponentiation
    /// receives them, so a blinded exponent computed and not passed on
    /// fails here.
    #[test]
    fn the_blinded_exponents_reach_the_exponentiation() {
        blinded_exponents_reach_the_exponentiation(&crate::testkey::test_private_key());
        // And at 3072 and 4096 bits, whose halves the dual kernels at 1536
        // and 2048 bits take where the CPU has IFMA.
        #[cfg(feature = "std")]
        {
            let mut rng = ic_drbg::Rng::from_entropy(&[0xb7u8; 32], b"exponents").unwrap();
            for bits in [3072usize, 4096] {
                blinded_exponents_reach_the_exponentiation(&generate(bits, &mut rng).unwrap());
            }
        }
    }

    fn blinded_exponents_reach_the_exponentiation(key: &RsaPrivateKey) {
        let crt = key.crt().unwrap();
        let size = key.size();
        let mut block = vec![0x3cu8; size];
        block[0] = 0;
        let mut out = vec![0u8; size];
        let bits = crt.half_bits + 64;
        let ifma_here = crate::uint::backend_for(crt.p.limbs()) == crate::uint::Backend::Ifma;
        for portable in [false, true] {
            let (result, seen) = crate::uint::record_exponents(|| {
                if portable {
                    with_portable(|| key.raw_private(&block, &mut out))
                } else {
                    key.raw_private(&block, &mut out)
                }
            });
            result.unwrap();
            let k = last_blinding();
            assert!(k[0] != 0 && k[1] != 0, "a factor of zero");
            let seen: std::vec::Vec<_> = seen.into_iter().filter(|(_, _, b)| *b == bits).collect();
            assert_eq!(
                seen.len(),
                2,
                "portable {portable}: two blinded exponentiations"
            );
            for ((ifma, words, _), (m, d, k)) in seen
                .iter()
                .zip([(&crt.p, &crt.dp, k[0]), (&crt.q, &crt.dq, k[1])])
            {
                assert_eq!(*ifma, !portable && ifma_here, "which path took it");
                let mut want = BlindedUint::ZERO;
                blind_exponent(m, d, k, &mut want);
                let n = words.len().min(want.0.len());
                assert_eq!(words[..n], want.0[..n], "portable {portable}, ifma {ifma}");
                assert!(words[n..].iter().all(|&w| w == 0));
                assert!(want.0[n..].iter().all(|&w| w == 0));
                let mut unblinded = BlindedUint::ZERO;
                blind_exponent(m, d, 0, &mut unblinded);
                assert_ne!(words[..n], unblinded.0[..n], "the exponent was not blinded");
            }
            println!("{} bits, portable {portable}: ifma {}", 8 * size, seen[0].0);
        }
    }

    /// Two keys built from the same primes use different blinding factors
    /// for the same block at the same count: each draws its own salt when it
    /// is built, so a key loaded again does not repeat its factors.
    #[cfg(feature = "std")]
    #[test]
    fn keys_built_again_use_different_factors() {
        let first = crate::testkey::test_private_key();
        let half = first.size() / 2;
        let (mut p, mut q) = (vec![0u8; half], vec![0u8; half]);
        first.prime_bytes(&mut p, &mut q).unwrap();
        let second = RsaPrivateKey::from_primes(&p, &q, PUBLIC_EXPONENT).unwrap();
        let size = first.size();
        let mut block = vec![0x6du8; size];
        block[0] = 0;
        let (mut a, mut b) = (vec![0u8; size], vec![0u8; size]);
        first.set_blinding_counter(0);
        first.raw_private(&block, &mut a).unwrap();
        let ka = last_blinding();
        second.set_blinding_counter(0);
        second.raw_private(&block, &mut b).unwrap();
        let kb = last_blinding();
        assert_eq!(a, b);
        assert_ne!(ka, kb, "a key built again repeated its factors");
    }

    /// With the caller's randomness, the same key, block and count give
    /// different factors; without it, the same ones. PSS signing and key
    /// generation's pairwise consistency test pass it; PKCS#1 v1.5 signing,
    /// having no random source, does not.
    #[test]
    fn the_callers_randomness_changes_the_factors() {
        let mut rng = ic_drbg::Rng::from_entropy(&[0xb4u8; 32], b"blinding").unwrap();
        let key = crate::testkey::test_private_key();
        let size = key.size();
        let mut block = vec![0x21u8; size];
        block[0] = 0;
        let (mut a, mut b) = (vec![0u8; size], vec![0u8; size]);
        let mut factors = vec![];
        for _ in 0..2 {
            let mut fresh = [0u8; BLINDING_FRESH];
            rng.fill(&mut fresh).unwrap();
            key.set_blinding_counter(9);
            key.raw_private_fresh(&block, &mut a, Some(&fresh)).unwrap();
            assert_eq!(last_fresh(), Some(fresh));
            factors.push(last_blinding());
        }
        assert_ne!(
            factors[0], factors[1],
            "the caller's randomness was ignored"
        );
        key.set_blinding_counter(9);
        key.raw_private(&block, &mut b).unwrap();
        assert_eq!(a, b);
        let without = last_blinding();
        assert!(!factors.contains(&without));
        key.set_blinding_counter(9);
        key.raw_private(&block, &mut b).unwrap();
        assert_eq!(last_blinding(), without);

        let mut sig = vec![0u8; size];
        crate::pss::PssSha256::sign(&key, b"fresh", &mut rng, &mut sig).unwrap();
        assert!(
            last_fresh().is_some_and(|f| f != [0u8; BLINDING_FRESH]),
            "PSS"
        );
        crate::pkcs1::Pkcs1Sha256::sign(&key, b"fresh", &mut sig).unwrap();
        assert_eq!(last_fresh(), None, "PKCS#1 v1.5");
        let generated = generate(2176, &mut rng).unwrap();
        assert!(generated.uses_crt());
        assert!(last_fresh().is_some(), "the pairwise consistency test");
    }

    /// A random prime of `limbs` words, with the generator's own candidate
    /// search and primality test.
    fn random_prime(limbs: usize, rng: &mut ic_drbg::Rng) -> Modulus {
        loop {
            let mut c = Uint::ZERO;
            random_candidate_into(64 * limbs, rng, &mut c).unwrap();
            if is_probable_prime(&c, limbs, 4, rng).unwrap() {
                return Modulus::new(c).unwrap();
            }
        }
    }

    /// A random value below `2^(64 limbs)`.
    fn random_uint(limbs: usize, rng: &mut ic_drbg::Rng) -> Uint {
        let mut bytes = vec![0u8; 8 * limbs];
        rng.fill(&mut bytes).unwrap();
        Uint::from_be_bytes(&bytes).unwrap()
    }

    /// The blinded exponentiation is the unblinded one: for random primes
    /// `p`, exponents `d` and bases `x`, `x^(d + k (p - 1)) = x^d mod p`, by
    /// Fermat, for random `k` and for 0, 1 and `2^64 - 1`. The bases include
    /// zero, where both sides are zero, and `p - 1`. On the portable path and
    /// on the backend this CPU takes. Checked against [`Modulus::pow`] with
    /// `d` itself, not against stored values.
    #[test]
    fn the_blinded_exponentiation_equals_the_unblinded_one() {
        let mut rng = ic_drbg::Rng::from_entropy(&[0xb1u8; 32], b"blinding").unwrap();
        let widths: &[usize] = if cfg!(debug_assertions) {
            &[4, 8, 16, 17]
        } else {
            &[4, 8, 16, 17, 24, 32]
        };
        let mut checked = 0;
        for &limbs in widths {
            for _ in 0..3 {
                let p = random_prime(limbs, &mut rng);
                let bits = 64 * limbs;
                let mut p1 = *p.value();
                p1.sub_assign(&Uint::one(), limbs);
                let mut bases = vec![Uint::ZERO, p1];
                for _ in 0..3 {
                    bases.push(p.reduce_once(&random_uint(limbs, &mut rng)));
                }
                let mut d = p.reduce_once(&random_uint(limbs, &mut rng));
                // dP is never zero, and 0^0 is one where 0^(k (p - 1)) is not.
                d.0[0] |= 1;
                let mut ks = vec![0u64, 1, u64::MAX];
                for _ in 0..3 {
                    let mut k = [0u8; 8];
                    rng.fill(&mut k).unwrap();
                    ks.push(u64::from_be_bytes(k));
                }
                for x in &bases {
                    let want = with_portable(|| p.pow(x, &d, bits));
                    for &k in &ks {
                        let mut got = Uint::ZERO;
                        blinded_pow(&p, x, &d, k, bits, &mut got);
                        assert_eq!(got, want, "{limbs} limbs, k = {k:#x}");
                        let mut got = Uint::ZERO;
                        with_portable(|| blinded_pow(&p, x, &d, k, bits, &mut got));
                        assert_eq!(got, want, "{limbs} limbs, k = {k:#x}, portable");
                        checked += 1;
                    }
                }
            }
        }
        println!("{checked} blinded exponentiations checked");
    }

    /// The private operation on random keys of 2048, 3072 and 4096 bits, on
    /// the backend this CPU takes -- with IFMA, both CRT halves in one loop at
    /// every size -- against the portable path, byte for byte: blocks of
    /// zero, of `p`, `2p` and `q` (whose halves reduce to zero modulo one
    /// prime and not the other), of `n - 1`, and random. And for each key
    /// the two halves together ([`blinded_pow2`], on the dual kernel) against
    /// each alone ([`blinded_pow`], on the single one) at random factors, for
    /// bases of zero, `p - 1` and random. The operation also checks its own result against the public
    /// exponent. With `std` only, where the backend can be other than the
    /// portable path it is compared with.
    #[cfg(feature = "std")]
    #[test]
    fn the_crt_halves_together_equal_each_alone() {
        let mut rng = ic_drbg::Rng::from_entropy(&[0xb5u8; 32], b"crt pair").unwrap();
        for bits in [2048usize, 3072, 4096] {
            let key = generate(bits, &mut rng).unwrap();
            let crt = key.crt().unwrap();
            let size = key.size();
            let half = size / 2;
            let (mut p, mut q) = (vec![0u8; half], vec![0u8; half]);
            key.prime_bytes(&mut p, &mut q).unwrap();
            let padded = |x: &[u8]| {
                let mut b = vec![0u8; size];
                b[size - x.len()..].copy_from_slice(x);
                b
            };
            let mut blocks = vec![vec![0u8; size], padded(&p), padded(&q)];
            // 2p, one bit wider than p and still below n.
            let mut two_p = vec![0u8; half + 1];
            let mut carry = 0u8;
            for (o, &x) in two_p.iter_mut().rev().zip(p.iter().rev()) {
                *o = (x << 1) | carry;
                carry = x >> 7;
            }
            two_p[0] = carry;
            blocks.push(padded(&two_p));
            let mut n_minus_1 = vec![0u8; size];
            key.public_key().modulus_bytes(&mut n_minus_1).unwrap();
            n_minus_1[size - 1] -= 1; // n is odd
            blocks.push(n_minus_1);
            for _ in 0..3 {
                let mut b = vec![0u8; size];
                rng.fill(&mut b[1..]).unwrap();
                blocks.push(b);
            }
            for (i, c) in blocks.iter().enumerate() {
                let (mut got, mut want) = (vec![0u8; size], vec![0u8; size]);
                key.raw_private(c, &mut got).unwrap();
                with_portable(|| key.raw_private(c, &mut want)).unwrap();
                assert_eq!(got, want, "{bits} bits, block {i}");
            }

            let mut p1 = *crt.p.value();
            p1.sub_assign(&Uint::one(), crt.p.limbs());
            let mut q1 = *crt.q.value();
            q1.sub_assign(&Uint::one(), crt.q.limbs());
            let limbs = crt.p.limbs();
            let rand =
                |rng: &mut ic_drbg::Rng, m: &Modulus| m.reduce_once(&random_uint(limbs, rng));
            let bp = [Uint::ZERO, p1, rand(&mut rng, &crt.p)];
            let bq = [Uint::ZERO, q1, rand(&mut rng, &crt.q)];
            for (i, x0) in bp.iter().enumerate() {
                for (j, x1) in bq.iter().enumerate() {
                    let mut k = [0u8; 16];
                    rng.fill(&mut k).unwrap();
                    let k = [
                        u64::from_be_bytes(k[..8].try_into().unwrap()),
                        u64::from_be_bytes(k[8..].try_into().unwrap()),
                    ];
                    let (mut w0, mut w1) = (Uint::ZERO, Uint::ZERO);
                    blinded_pow(&crt.p, x0, &crt.dp, k[0], crt.half_bits, &mut w0);
                    blinded_pow(&crt.q, x1, &crt.dq, k[1], crt.half_bits, &mut w1);
                    for portable in [false, true] {
                        let (mut g0, mut g1) = (Uint::ZERO, Uint::ZERO);
                        let mut run = || blinded_pow2(crt, [x0, x1], k, [&mut g0, &mut g1]);
                        if portable {
                            with_portable(run);
                        } else {
                            run();
                        }
                        assert_eq!(
                            [g0, g1],
                            [w0, w1],
                            "{bits} bits, bases {i} and {j}, portable {portable}"
                        );
                    }
                }
            }
        }
    }

    /// `d + k (p - 1)` is what it says, against a product computed another
    /// way: `k (p - 1)` by [`mul_vartime`] at two words of `k`.
    #[test]
    fn the_blinded_exponent_is_d_plus_k_times_p_minus_1() {
        let mut rng = ic_drbg::Rng::from_entropy(&[0xb2u8; 32], b"blinding").unwrap();
        for limbs in [1usize, 4, 16, 32, 64] {
            let mut n = random_uint(limbs, &mut rng);
            n.0[0] |= 1;
            n.0[limbs - 1] |= 1 << 63;
            let m = Modulus::new(n).unwrap();
            let d = m.reduce_once(&random_uint(limbs, &mut rng));
            for k in [0u64, 1, 0x8000_0000_0000_0001, u64::MAX] {
                let mut got = BlindedUint::ZERO;
                blind_exponent(&m, &d, k, &mut got);
                let mut n1 = n;
                n1.sub_assign(&Uint::one(), limbs);
                let product: FixedUint<{ MAX_LIMBS + 2 }> = mul_vartime(
                    &n1.resize::<{ MAX_LIMBS + 2 }>(),
                    &FixedUint::from_u64(k),
                    limbs,
                    1,
                );
                let mut want = product;
                want.add_assign(&d.resize(), limbs + 1);
                assert_eq!(
                    got.resize::<{ MAX_LIMBS + 2 }>(),
                    want,
                    "{limbs} limbs, k = {k:#x}"
                );
            }
        }
    }

    /// The private operation on blocks that are zero modulo `p` or `q` --
    /// zero itself, `p`, `2p`, `q` and `p q - p` -- and on random blocks
    /// gives what the plain exponentiation by `d` gives, on the pinned key
    /// and on a generated one, on both paths.
    #[test]
    fn blinded_crt_agrees_with_plain_d_including_multiples_of_the_primes() {
        let mut rng = ic_drbg::Rng::from_entropy(&[0xb3u8; 32], b"blinding").unwrap();
        let mut keys = vec![crate::testkey::test_private_key()];
        keys.push(generate(2176, &mut rng).unwrap());
        if !cfg!(debug_assertions) {
            keys.push(generate(2048, &mut rng).unwrap());
            keys.push(generate(3072, &mut rng).unwrap());
        }
        for key in &keys {
            let size = key.size();
            let half = size / 2;
            let mut n = vec![0u8; size];
            key.public_key().modulus_bytes(&mut n).unwrap();
            let mut d = vec![0u8; size];
            key.exponent_bytes(&mut d).unwrap();
            let plain = RsaPrivateKey::from_components(&n, PUBLIC_EXPONENT, &d).unwrap();
            let (mut p, mut q) = (vec![0u8; half], vec![0u8; half]);
            key.prime_bytes(&mut p, &mut q).unwrap();

            let pad = |x: &[u8]| {
                let mut b = vec![0u8; size];
                b[size - x.len()..].copy_from_slice(x);
                b
            };
            let nu = WideUint::from_be_bytes(&n).unwrap();
            let pu = WideUint::from_be_bytes(&p).unwrap();
            let mut two_p = pu;
            two_p.add_assign(&pu, 2 * MAX_LIMBS);
            let mut n_minus_p = nu;
            n_minus_p.sub_assign(&pu, 2 * MAX_LIMBS);
            let mut blocks = vec![vec![0u8; size], pad(&p), pad(&q)];
            for x in [two_p, n_minus_p] {
                let mut b = vec![0u8; size];
                x.to_be_bytes(&mut b);
                blocks.push(b);
            }
            for _ in 0..8 {
                let mut b = vec![0u8; size];
                rng.fill(&mut b).unwrap();
                b[0] = 0;
                blocks.push(b);
            }
            for block in &blocks {
                let mut want = vec![0u8; size];
                plain.raw_private(block, &mut want).unwrap();
                let mut got = vec![0u8; size];
                key.raw_private(block, &mut got).unwrap();
                assert_eq!(got, want, "{} bits", 8 * size);
                with_portable(|| key.raw_private(block, &mut got)).unwrap();
                assert_eq!(got, want, "{} bits, portable", 8 * size);
            }
        }
    }

    /// Two private operations on the same block use different blinding
    /// factors, and give the same result: the call counter is part of what
    /// the factors are derived from. Set back to a count it has had, the
    /// counter gives that count's factors again, which is what makes the
    /// test hooks' values the private operation's.
    #[test]
    fn two_calls_on_one_block_use_different_factors() {
        let key = crate::testkey::test_private_key();
        let size = key.size();
        let mut block = vec![0x5au8; size];
        block[0] = 0;
        let (mut first, mut second) = (vec![0u8; size], vec![0u8; size]);

        key.set_blinding_counter(7);
        key.raw_private(&block, &mut first).unwrap();
        let k1 = last_blinding();
        key.raw_private(&block, &mut second).unwrap();
        let k2 = last_blinding();
        assert_eq!(first, second);
        assert_ne!(k1[0], k2[0], "kP repeated across calls");
        assert_ne!(k1[1], k2[1], "kQ repeated across calls");
        assert_ne!(k1[0], k1[1], "kP and kQ are one value");

        // Many calls, no repeat.
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            key.raw_private(&block, &mut second).unwrap();
            assert!(seen.insert(last_blinding()), "factors repeated");
        }

        // The same count and block, the same factors; a different block at
        // that count, different ones.
        key.set_blinding_counter(7);
        key.raw_private(&block, &mut second).unwrap();
        assert_eq!(last_blinding(), k1);
        key.set_blinding_counter(7);
        block[size - 1] ^= 1;
        key.raw_private(&block, &mut second).unwrap();
        assert_ne!(last_blinding(), k1);

        // The test hook reports the factors the operation used.
        let (mut bk, mut factors) = ([0u8; 32], [0u8; 16]);
        let (mut dp, mut dq) = (vec![0u8; size / 2 + 8], vec![0u8; size / 2 + 8]);
        block[size - 1] ^= 1;
        key.blinding_values(&block, 7, &mut bk, &mut factors, &mut dp, &mut dq)
            .unwrap();
        assert_eq!(factors[..8], k1[0].to_be_bytes());
        assert_eq!(factors[8..], k1[1].to_be_bytes());
    }
}
