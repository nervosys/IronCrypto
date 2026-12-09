//! Constant-time arithmetic modulo a prime, in Montgomery form.
//!
//! Each NIST curve needs two residue rings: the coordinate field GF(p) and the
//! scalar ring Z/nZ. They differ only in their modulus and their width, so
//! the `mont_field!` macro generates all of them — four for P-256 and P-384 —
//! from one implementation.
//!
//! # Deriving the constants
//!
//! Montgomery arithmetic needs `R^2 mod m` and `-m^-1 mod 2^64`. Both are
//! computed at compile time from the modulus rather than pasted in as magic
//! numbers: `R^2` by `2 * 64 * LIMBS` constant-time doublings, and the inverse
//! by Newton iteration. A transcription error in a hand-copied constant would
//! produce a library that computes confidently wrong answers. The only
//! constants left to get wrong are the modulus, the curve coefficient, and the
//! base point — and the tests check those against the curve equation and the
//! group order.

use ic_core::ct::Choice;

/// The widest curve supported here, in 64-bit limbs.
///
/// Nine, for P-521: 521 bits needs nine 64-bit words, and the top one carries
/// only nine significant bits. Nothing here requires the modulus to fill its
/// top limb — see `from_be_bytes` and `to_be_bytes`, which is where that
/// assumption used to live.
pub const MAX_LIMBS: usize = 9;

// # Two word sizes
//
// Values are always `[u64; N]`, and so are the constants. What differs by
// target is the word the carry chains and the Montgomery multiplication run
// on inside `adc`, `sbb` and `mont_mul`.
//
// On a 64-bit CPU, a `u64 * u64 -> u128` product is one or two instructions,
// and [`wide`] uses it. On 32-bit RISC-V the same code is a constant-time
// disaster: that CPU has no conditional move, and rustc builds a 128-bit carry
// from 32-bit comparisons joined by *branches* -- 100 of them in a P-256 point
// addition, 248 on P-521, on secret data. [`narrow`] runs the identical
// algorithms on 32-bit words with `u64` accumulators, so every carry is a
// shift of a value that cannot overflow, and nothing is compared.
//
// Both compute the same function: Montgomery form with `R = 2^(64 N)` is
// Montgomery form with `R = 2^(32 * 2N)`, and `-m^-1 mod 2^32` is the low half
// of `-m^-1 mod 2^64`. So the representation, every constant and every result
// is bit for bit the same, and the tests below compare the two directly.
// `narrow` is selected on `riscv32`, and anywhere under `--cfg ic_limb32`, the
// flag that also selects the 32-bit Curve25519 field.

#[cfg(not(any(target_arch = "riscv32", ic_limb32)))]
pub(crate) use wide::{adc, mont_mul, sbb};

#[cfg(any(target_arch = "riscv32", ic_limb32))]
pub(crate) use narrow::{adc, mont_mul, sbb};

/// 64-bit words, `u128` products: for CPUs with a 64-bit multiplier.
#[cfg(any(test, not(any(target_arch = "riscv32", ic_limb32))))]
pub(crate) mod wide {
    use super::MAX_LIMBS;

    /// Add two multi-limb values, returning the sum and the carry out.
    #[inline]
    pub(crate) const fn adc<const N: usize>(a: [u64; N], b: [u64; N]) -> ([u64; N], u64) {
        let mut out = [0u64; N];
        let mut carry = 0u128;
        let mut i = 0;
        while i < N {
            let sum = (a[i] as u128) + (b[i] as u128) + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
            i += 1;
        }
        (out, carry as u64)
    }

    /// Subtract two multi-limb values, returning the difference and the borrow out.
    #[inline]
    pub(crate) const fn sbb<const N: usize>(a: [u64; N], b: [u64; N]) -> ([u64; N], u64) {
        let mut out = [0u64; N];
        let mut borrow = 0u128;
        let mut i = 0;
        while i < N {
            let diff = (a[i] as u128)
                .wrapping_sub(b[i] as u128)
                .wrapping_sub(borrow);
            out[i] = diff as u64;
            borrow = (diff >> 127) & 1;
            i += 1;
        }
        (out, borrow as u64)
    }

    /// `x * y` for two words, as a `u128`.
    ///
    /// `wrapping_mul` and not `*`: a product of two 64-bit values is below
    /// `2^128` and never wraps, so the instruction is the same, but the model
    /// checker tests `*` for overflow with a multiplier whose SMT encoding is
    /// wrong in CBMC 6.11 (docs/PROOFS.md). A function of its own so that the
    /// proofs can replace the multiplication, and only the multiplication, by
    /// an arbitrary bounded value (`proofs`).
    #[inline(always)]
    pub(crate) const fn word_mul(x: u64, y: u64) -> u128 {
        (x as u128).wrapping_mul(y as u128)
    }

    /// The quotient digit of one Montgomery step: `t0 * neg_inv mod 2^64`,
    /// the `u` for which `t0 + u * m0` is a multiple of `2^64`. A function of
    /// its own for the proofs, like [`word_mul`].
    #[inline(always)]
    pub(crate) const fn quotient_digit(t0: u64, neg_inv: u64) -> u64 {
        t0.wrapping_mul(neg_inv)
    }

    /// The last step of Montgomery multiplication, on the loops' `t` (below
    /// `2 m`): returns `t - m`, `t`, and whether the first is the answer.
    #[inline(always)]
    pub(crate) const fn close<const N: usize>(
        t: [u64; MAX_LIMBS + 2],
        m: [u64; N],
    ) -> ([u64; N], [u64; N], u64) {
        // A single conditional subtraction brings the result below m.
        let mut lo = [0u64; N];
        let mut k = 0;
        while k < N {
            lo[k] = t[k];
            k += 1;
        }
        let (reduced, borrow) = sbb(lo, m);
        (reduced, lo, t[N] | (1 - borrow))
    }

    /// The first half of one outer iteration of the Montgomery multiplication
    /// (CIOS), for the multiplier word `$bi`: `t += a * bi`, into `N + 2`
    /// words.
    ///
    /// A macro, expanded in `mont_mul` and, for the
    /// proofs, in the functions `cios_mul_phase` and `cios_reduce_phase`: the same
    /// tokens, so what the proofs take a phase or a row at a time is what the
    /// loop runs. Written as a function called from the loop instead, the
    /// compiled code of the other curves changed (P-521's multiplication among
    /// them), as it did for P-256's schoolbook.
    macro_rules! cios_mul_phase {
        ($t:ident, $a:ident, $bi:expr) => {{
            // t += a * bi
            let mut carry = 0u128;
            let mut j = 0;
            while j < N {
                let sum = ($t[j] as u128) + word_mul($a[j], $bi) + carry;
                $t[j] = sum as u64;
                carry = sum >> 64;
                j += 1;
            }
            let sum = ($t[N] as u128) + carry;
            $t[N] = sum as u64;
            $t[N + 1] = (sum >> 64) as u64;
        }};
    }

    /// The second half: `t = (t + u m) / 2^64` for the quotient digit `u` of
    /// `t[0]`, leaving `t[N + 1]` zero.
    macro_rules! cios_reduce_phase {
        ($t:ident, $m:ident, $neg_inv:ident) => {{
            // t = (t + m * (t[0] * neg_inv mod 2^64)) / 2^64
            let u = quotient_digit($t[0], $neg_inv);
            let sum = ($t[0] as u128) + word_mul(u, $m[0]);
            let mut carry = sum >> 64;
            let mut j = 1;
            while j < N {
                let sum = ($t[j] as u128) + word_mul(u, $m[j]) + carry;
                $t[j - 1] = sum as u64;
                carry = sum >> 64;
                j += 1;
            }
            let sum = ($t[N] as u128) + carry;
            $t[N - 1] = sum as u64;
            $t[N] = ($t[N + 1] as u128 + (sum >> 64)) as u64;
            $t[N + 1] = 0;
        }};
    }

    /// One outer iteration: the two phases. On entry `t[N + 1]` is zero; on
    /// exit it is again.
    macro_rules! cios_row {
        ($t:ident, $a:ident, $bi:expr, $m:ident, $neg_inv:ident) => {{
            cios_mul_phase!($t, $a, $bi);
            cios_reduce_phase!($t, $m, $neg_inv);
        }};
    }

    /// [`cios_mul_phase`] as a function, for the proofs only.
    #[cfg(kani)]
    pub(crate) fn cios_mul_phase<const N: usize>(
        t: &mut [u64; MAX_LIMBS + 2],
        a: [u64; N],
        bi: u64,
    ) {
        cios_mul_phase!(t, a, bi)
    }

    /// [`cios_reduce_phase`] as a function, for the proofs only.
    #[cfg(kani)]
    pub(crate) fn cios_reduce_phase<const N: usize>(
        t: &mut [u64; MAX_LIMBS + 2],
        m: [u64; N],
        neg_inv: u64,
    ) {
        cios_reduce_phase!(t, m, neg_inv)
    }

    /// Montgomery multiplication (CIOS), up to its last step: returns `t - m`,
    /// `t`, and whether the first is the answer. The caller makes that choice,
    /// with a barrier at run time and without one in a `const`.
    ///
    /// `inline(always)`: as a plain `#[inline]` function, called through
    /// the macro, it stopped being inlined into the point formulas, and P-256
    /// point addition went from 424 to 500-650 ns while a field
    /// multiplication timed alone did not move.
    #[inline(always)]
    pub(crate) const fn mont_mul<const N: usize>(
        a: [u64; N],
        b: [u64; N],
        m: [u64; N],
        neg_inv: u64,
    ) -> ([u64; N], [u64; N], u64) {
        // Scratch is sized for the widest supported curve rather than
        // `N + 2`, which Rust cannot yet express generically.
        let mut t = [0u64; MAX_LIMBS + 2];
        let mut i = 0;
        while i < N {
            cios_row!(t, a, b[i], m, neg_inv);
            i += 1;
        }

        close(t, m)
    }
}

/// 32-bit words, `u64` accumulators: for 32-bit RISC-V. The same algorithms as
/// [`wide`], a word at a time where it takes a limb at a time. No sum below
/// can overflow its `u64` -- `(2^32 - 1)^2 + 2 (2^32 - 1) = 2^64 - 1` -- so each
/// carry is a shift and no comparison is ever made.
#[cfg(any(test, target_arch = "riscv32", ic_limb32))]
pub(crate) mod narrow {
    use super::MAX_LIMBS;

    /// `x` as 32-bit words, least significant first.
    ///
    /// Every shift here is by a constant. Indexing a word as `x[k / 2] >>
    /// (32 * (k % 2))` shifts a `u64` by a variable amount, which 32-bit
    /// RISC-V does with a branch on whether it reaches 32 -- a branch on an
    /// index, not a secret, but one the compiled code need not have.
    #[inline(always)]
    const fn words<const N: usize>(x: &[u64; N]) -> [u32; 2 * MAX_LIMBS] {
        let mut w = [0u32; 2 * MAX_LIMBS];
        let mut i = 0;
        while i < N {
            w[2 * i] = x[i] as u32;
            w[2 * i + 1] = (x[i] >> 32) as u32;
            i += 1;
        }
        w
    }

    /// Add two multi-limb values, returning the sum and the carry out.
    #[inline]
    pub(crate) const fn adc<const N: usize>(a: [u64; N], b: [u64; N]) -> ([u64; N], u64) {
        let mut out = [0u64; N];
        let mut carry = 0u64;
        let mut i = 0;
        while i < N {
            let lo = (a[i] as u32 as u64) + (b[i] as u32 as u64) + carry;
            let hi = (a[i] >> 32) + (b[i] >> 32) + (lo >> 32);
            out[i] = (lo as u32 as u64) | (hi << 32);
            carry = hi >> 32;
            i += 1;
        }
        (out, carry)
    }

    /// Subtract two multi-limb values, returning the difference and the
    /// borrow out.
    #[inline]
    pub(crate) const fn sbb<const N: usize>(a: [u64; N], b: [u64; N]) -> ([u64; N], u64) {
        let mut out = [0u64; N];
        let mut borrow = 0u64;
        let mut i = 0;
        while i < N {
            let lo = (a[i] as u32 as u64)
                .wrapping_sub(b[i] as u32 as u64)
                .wrapping_sub(borrow);
            let hi = (a[i] >> 32).wrapping_sub(b[i] >> 32).wrapping_sub(lo >> 63);
            out[i] = (lo as u32 as u64) | (hi << 32);
            borrow = hi >> 63;
            i += 1;
        }
        (out, borrow)
    }

    /// Montgomery multiplication (CIOS) on 32-bit words; see
    /// [`super::wide::mont_mul`] for the contract, which is the same.
    #[inline]
    pub(crate) const fn mont_mul<const N: usize>(
        a: [u64; N],
        b: [u64; N],
        m: [u64; N],
        neg_inv: u64,
    ) -> ([u64; N], [u64; N], u64) {
        let m_limbs = m;
        // -m^-1 mod 2^32 is -m^-1 mod 2^64, reduced.
        let neg_inv = neg_inv as u32;
        let n = 2 * N;
        let (a, m) = (words(&a), words(&m));
        let b = words(&b);
        let mut t = [0u32; 2 * MAX_LIMBS + 2];
        let mut i = 0;
        while i < n {
            // t += a * b_i
            let bi = b[i] as u64;
            let mut carry = 0u64;
            let mut j = 0;
            while j < n {
                let sum = (t[j] as u64) + (a[j] as u64) * bi + carry;
                t[j] = sum as u32;
                carry = sum >> 32;
                j += 1;
            }
            let sum = (t[n] as u64) + carry;
            t[n] = sum as u32;
            t[n + 1] = (sum >> 32) as u32;

            // t = (t + m * (t_0 * neg_inv mod 2^32)) / 2^32
            let u = t[0].wrapping_mul(neg_inv) as u64;
            let sum = (t[0] as u64) + u * (m[0] as u64);
            let mut carry = sum >> 32;
            let mut j = 1;
            while j < n {
                let sum = (t[j] as u64) + u * (m[j] as u64) + carry;
                t[j - 1] = sum as u32;
                carry = sum >> 32;
                j += 1;
            }
            let sum = (t[n] as u64) + carry;
            t[n - 1] = sum as u32;
            t[n] = t[n + 1] + (sum >> 32) as u32;
            t[n + 1] = 0;
            i += 1;
        }

        let mut lo = [0u64; N];
        let mut k = 0;
        while k < N {
            lo[k] = (t[2 * k] as u64) | ((t[2 * k + 1] as u64) << 32);
            k += 1;
        }
        let (reduced, borrow) = sbb(lo, m_limbs);
        (reduced, lo, t[n] as u64 | (1 - borrow))
    }
}

/// Branch-free select: `a` when `mask` is all ones, `b` when it is zero.
#[inline]
pub(crate) const fn select<const N: usize>(mask: u64, a: [u64; N], b: [u64; N]) -> [u64; N] {
    let mut out = [0u64; N];
    let mut i = 0;
    while i < N {
        out[i] = b[i] ^ (mask & (a[i] ^ b[i]));
        i += 1;
    }
    out
}

/// [`select`] behind an optimisation barrier, for every runtime use.
///
/// `select` is branch-free as written, but its mask is almost always
/// `flag.wrapping_neg()` for a flag the compiler can see is 0 or 1 -- a carry, a
/// borrow. A compiler that knows that may recognise `b ^ (mask & (a ^ b))` as
/// "choose `a` or `b`", and on a CPU with no conditional move, such as
/// Cortex-M0, emit a branch on a secret. The barrier hides the mask's range.
/// It is `ic_core::ct::value_barrier`, which keeps the mask in a register:
/// `core::hint::black_box`, used here before 2026-12-05, stored it to the
/// stack, where the last carry or borrow of a field operation stayed after
/// the call returned (docs/CONSTANT_TIME.md, "NIST curves and Ed448: register
/// barriers").
///
/// Defence in depth rather than a fix, and worth being exact about: with rustc
/// 1.98 no branch comes back on Cortex-M0 or RISC-V when the barrier is
/// removed. The branches that were there came from field subtraction adding
/// the modulus as a constant; see `sub`. It costs up to five percent on
/// x86-64 and is kept because relying on the optimiser's current choices is
/// what this workspace's constant-time policy exists to avoid.
///
/// `select` itself stays `const`, and barrier-free, for the curve constants
/// computed at compile time, where nothing is secret and no barrier is
/// allowed.
#[inline]
pub(crate) fn select_ct<const N: usize>(mask: u64, a: [u64; N], b: [u64; N]) -> [u64; N] {
    select(ic_core::ct::value_barrier(mask), a, b)
}

/// Two masks, each behind [`ic_core::ct::value_barrier`]: the identity
/// tests of the point additions, which used to share one `black_box` on the
/// pair.
///
/// Per element is the same guarantee here. Each mask only ever selects
/// between two values, with an AND; neither is an index or a count, and
/// nothing relates the two. A barrier on each removes everything the
/// optimiser knew about that mask -- that it is 0 or all ones, that it came
/// from a comparison with zero -- which is all the barrier on the pair
/// removed. What the pair's `black_box` also did was store both to the stack,
/// where the last pair, whether the last digit was zero, stayed after the
/// call returned. The table scans' one-hot masks, where the array does
/// matter, keep theirs: [`ScanMasks`].
#[inline(always)]
pub(crate) fn barrier2(masks: [u64; 2]) -> [u64; 2] {
    [
        ic_core::ct::value_barrier(masks[0]),
        ic_core::ct::value_barrier(masks[1]),
    ]
}

/// The masks for a scan of `E` entries, for [`Field::or_masked`] and the
/// curves' vector scans: entry `i`'s mask is all ones when
/// `i + offset == index` and zero otherwise, all of them behind one barrier.
/// One barrier for the whole scan rather than one per entry, and the scan
/// itself is then plain masking the compiler can vectorise.
///
/// The array stays where the caller declared it and is wiped when dropped.
/// It has to be in memory: the rolled scan loops read it by a counter, and
/// the AVX2 and IFMA scans take it by address. Made in place and read by
/// reference, it is never moved or copied, so the wipe on drop clears the
/// only place it was: without it, the one-hot encoding of the last digit's
/// magnitude stayed in the dead stack after each multiplication, and a
/// build without `std` scrubs nothing. Callers hold it in a block that
/// ends as soon as the scan has read it, so the wipe comes before their
/// result is worked on: wiped at the end of the function instead, after
/// the result's stores, it cost ECDSA P-384 signing about a tenth on a Zen 5
/// (docs/CONSTANT_TIME.md, "The table scans' one-hot masks"). Never end it
/// with `drop(masks)`: that moves the array into `drop`'s argument, and the
/// wipe clears the copy and leaves the original.
///
/// The barrier is on the array's address, not its value: the empty
/// assembly block behind `black_box` sees the pointer and clobbers memory,
/// so the compiler can know nothing of what the array holds, as when the
/// array itself went through `black_box` -- and it stores nothing to the
/// stack for it but, at most, the address.
pub(crate) struct ScanMasks<const E: usize>([u64; E]);

impl<const E: usize> ScanMasks<E> {
    /// All zeros, which selects no entry: public, so a copy of it is
    /// nothing to wipe. [`ScanMasks::set`] fills it where it is.
    #[inline(always)]
    pub(crate) fn zeroed() -> Self {
        Self([0u64; E])
    }

    /// Set the masks for `index`, in place, behind the barrier.
    ///
    /// The xor is zero exactly when the two are equal, and only zero minus
    /// one sets the top bit of a value below 2^32; nothing is compared.
    #[inline(always)]
    pub(crate) fn set(&mut self, index: u32, offset: u32) {
        for (i, m) in self.0.iter_mut().enumerate() {
            let bit = (((i as u32 + offset) ^ index) as u64).wrapping_sub(1) >> 63;
            *m = bit.wrapping_neg();
        }
        core::hint::black_box(&mut self.0);
    }

    /// The masks, by reference.
    #[inline(always)]
    pub(crate) fn get(&self) -> &[u64; E] {
        &self.0
    }
}

impl<const E: usize> Drop for ScanMasks<E> {
    /// Volatile stores and a compiler fence ([`ic_core::Zeroize`]), which
    /// the optimiser keeps.
    #[inline(always)]
    fn drop(&mut self) {
        ic_core::Zeroize::zeroize(&mut self.0);
    }
}

/// Double `x` modulo `m`, in constant time.
#[inline]
const fn double_mod<const N: usize>(x: [u64; N], m: [u64; N]) -> [u64; N] {
    let (sum, carry) = adc(x, x);
    let (reduced, borrow) = sbb(sum, m);
    // Reduce when the sum overflowed the limb width, or is already >= m.
    let need = carry | (1 - borrow);
    select(need.wrapping_neg(), reduced, sum)
}

/// `R^2 mod m`, where `R = 2^(64*N)`.
///
/// Computed by doubling one `2 * 64 * N` times, so no constant is transcribed
/// by hand.
pub(crate) const fn compute_r2<const N: usize>(m: [u64; N]) -> [u64; N] {
    let mut x = [0u64; N];
    x[0] = 1;
    let mut i = 0;
    while i < 128 * N {
        x = double_mod(x, m);
        i += 1;
    }
    x
}

/// Bytes `from_bytes` scrubs below its frame once the decoding has
/// returned: the decoding's frame and the conversion's below it, with
/// margin. On x86-64 the conversion alone is 144 bytes for P-384 and 216 for
/// P-521, with its saved registers and return address.
pub(crate) const DECODE_SCRUB: usize = 1024;

/// Decode big-endian bytes into little-endian limbs.
///
/// The byte width need not be `8 * N`: P-521's field elements are 66 bytes in
/// nine limbs, so the top limb takes only two of them. Indexing from the least
/// significant end rather than slicing fixed eight-byte windows is what makes
/// that work, and it is why this is a helper rather than four lines inlined in
/// the macro.
#[inline]
pub(crate) fn from_be_bytes<const N: usize>(bytes: &[u8]) -> [u64; N] {
    // Whole words from the right, the top one zero-padded (P-521's 66 bytes
    // leave two). Every length here is the curve's, so the compiled form is
    // straight-line: a byte loop compiled to a loop, which the compiled-code
    // gate (`scripts/check-ct.py`) rejects even with a public count.
    let mut limbs = [0u64; N];
    let mut chunks = bytes.rchunks(8);
    for limb in limbs.iter_mut() {
        if let Some(chunk) = chunks.next() {
            let mut word = [0u8; 8];
            word[8 - chunk.len()..].copy_from_slice(chunk);
            *limb = u64::from_be_bytes(word);
        }
    }
    limbs
}

/// Encode little-endian limbs as big-endian bytes, zero-padded on the left.
#[inline]
pub(crate) fn to_be_bytes<const N: usize>(limbs: &[u64; N], out: &mut [u8]) {
    // Whole words, as `from_be_bytes` reads them: indexing a byte as
    // `limb >> (8 * (i % 8))` shifts a u64 by a variable amount, which 32-bit
    // targets compile to a branch on whether it reaches 32.
    for (limb, chunk) in limbs.iter().zip(out.rchunks_mut(8)) {
        let word = limb.to_be_bytes();
        chunk.copy_from_slice(&word[8 - chunk.len()..]);
    }
}

/// Encode `limbs` (little-endian 64-bit words) into `B` big-endian bytes at
/// compile time, for exposing a ring's modulus in canonical byte order.
pub(crate) const fn modulus_to_be_bytes<const N: usize, const B: usize>(
    limbs: [u64; N],
) -> [u8; B] {
    let mut out = [0u8; B];
    let mut i = 0;
    while i < B {
        let byte_from_lsb = B - 1 - i;
        let limb = byte_from_lsb / 8;
        let shift = (byte_from_lsb % 8) * 8;
        out[i] = (limbs[limb] >> shift) as u8;
        i += 1;
    }
    out
}

/// `-m^-1 mod 2^64`, by Newton iteration.
///
/// `x_{k+1} = x_k * (2 - m * x_k)` doubles the number of correct bits each
/// step; starting from `m` (correct to 3 bits for odd `m`), six steps cover 64.
pub(crate) const fn compute_neg_inv(m0: u64) -> u64 {
    let mut inv = m0;
    let mut i = 0;
    while i < 6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
        i += 1;
    }
    inv.wrapping_neg()
}

/// The operations the group law and the signature schemes need from a residue
/// ring.
///
/// Implemented by every type the `mont_field!` macro generates, so the point
/// arithmetic can be written once and instantiated per curve.
pub trait Field: Copy + Clone + core::fmt::Debug + PartialEq + Eq + Sized {
    /// The canonical big-endian byte encoding.
    type Bytes: AsRef<[u8]> + AsMut<[u8]> + Copy;

    /// The additive identity.
    const ZERO: Self;
    /// The multiplicative identity.
    const ONE: Self;
    /// The ring modulus in canonical big-endian bytes.
    const MODULUS_BYTES: Self::Bytes;

    /// Ring addition.
    fn add(&self, rhs: &Self) -> Self;
    /// Ring subtraction.
    fn sub(&self, rhs: &Self) -> Self;
    /// Ring multiplication.
    fn mul(&self, rhs: &Self) -> Self;
    /// Squaring.
    fn square(&self) -> Self;
    /// Doubling, cheaper than a general addition.
    fn double(&self) -> Self;
    /// Tripling, used by the `a = -3` doubling formula.
    fn triple(&self) -> Self;
    /// Negation.
    fn neg(&self) -> Self;
    /// Multiplicative inverse, with `inverse(0) == 0`.
    fn invert(&self) -> Self;

    /// Decode a canonical encoding, rejecting values at or above the modulus.
    fn from_bytes(bytes: &Self::Bytes) -> Option<Self>;
    /// Decode a canonical encoding of a **public** value (such as a public-key
    /// coordinate or an ECDSA signature component), rejecting values at or
    /// above the modulus. Skips the stack scrub and secret-slot wipe of
    /// [`Self::from_bytes`]; never call this on a private key or nonce.
    fn from_bytes_public(bytes: &Self::Bytes) -> Option<Self> {
        Self::from_bytes(bytes)
    }
    /// Decode, reducing rather than rejecting.
    fn from_bytes_reduced(bytes: &Self::Bytes) -> Self;
    /// Encode canonically.
    fn to_bytes(&self) -> Self::Bytes;
    /// Build a zeroed byte buffer of the right width. Only the tests need one.
    #[cfg(test)]
    fn zero_bytes() -> Self::Bytes;

    /// Constant-time test for zero.
    fn is_zero(&self) -> Choice;
    /// Constant-time equality.
    fn ct_eq(&self, other: &Self) -> Choice;
    /// Constant-time conditional move.
    fn cmov(a: &mut Self, b: &Self, choice: Choice);
    /// `a |= b & mask`, word by word, for a mask that is all ones or zero and
    /// that the caller has already put behind a barrier ([`ScanMasks`]).
    ///
    /// A table scan: start from zero, and with exactly one mask set the
    /// accumulator ends as that entry. One mask per entry covers every
    /// coordinate, where a barrier per coordinate would be most of the
    /// scan's cost, and an AND and an OR per word is half a selection's work.
    fn or_masked(a: &mut Self, b: &Self, mask: u64);
    /// All ones when zero, zero otherwise, **without** a barrier: for a
    /// caller that gathers several masks and puts them behind barriers
    /// ([`barrier2`]) before using any.
    fn zero_mask(&self) -> u64;
    /// `a` where `mask` is all ones, `b` where it is zero, without a
    /// barrier: the mask must already be behind one.
    fn select_mask(mask: u64, a: &Self, b: &Self) -> Self;
    /// `-self` where `mask` is all ones, `self` where it is zero, in place,
    /// without a barrier on the mask: the caller puts it behind one.
    ///
    /// The table scans' conditional negation. `neg` and then `cmov` held
    /// the value and its negation in registers at once, which on x86-64 is
    /// more than there are for six limbs, and the compiler spilled the
    /// overflow to the stack, where it stayed after the call; P-256's `sub`
    /// takes its operands by address, so the value was copied to the stack
    /// for it as well. This is one subtraction from the modulus, `p - self`,
    /// which for a value below `p` never borrows, selected limb by limb
    /// where the mask is set and the value is not zero (whose negation is
    /// zero, not `p`): the limbs stream through, a few registers at a time.
    /// `self` must be below `p`, as every field element is.
    fn negate_masked(&mut self, mask: u64);
    /// Whether the canonical integer is odd — the SEC1 compression sign bit.
    fn is_odd(&self) -> Choice;
    /// Overwrite the limbs with zeros by volatile stores and a compiler
    /// fence (`ic_core::Zeroize` on the limb array), which the optimiser
    /// may not remove as dead. For a secret about to leave scope; see
    /// [`Wiped`], which calls it on every way out.
    fn wipe(&mut self);
}

/// A secret ring element -- a private scalar, a nonce, its inverse -- whose
/// limbs are wiped ([`Field::wipe`]) when it leaves scope, on every way out,
/// `?` and `continue` included.
///
/// For builds without `std`, where no stack scrub follows the operation: the
/// element types are `Copy` and have no `Drop`, so without this a scalar
/// stays in its dead slot after the function returns. The guard is not
/// `Copy`; the element inside still is.
///
/// What it wipes is this variable's storage and nothing else. Copies the
/// compiler made -- in registers, in spill slots, in a callee's frame, in a
/// temporary it moved the value through before it reached the guard -- are
/// not reachable from here, so this narrows what dead stack holds and does
/// not empty it (docs/CONSTANT_TIME.md, "ECDSA signing's stack depth and
/// the NIST scalars without `std`"). The test build records at each drop
/// whether the value was zero after the wipe (`wiped_probe`).
pub(crate) struct Wiped<F: Field>(F);

impl<F: Field> Wiped<F> {
    #[inline(always)]
    pub(crate) fn new(value: F) -> Self {
        Self(value)
    }
}

impl<F: Field> core::ops::Deref for Wiped<F> {
    type Target = F;
    #[inline(always)]
    fn deref(&self) -> &F {
        &self.0
    }
}

impl<F: Field> Drop for Wiped<F> {
    #[inline]
    fn drop(&mut self) {
        self.0.wipe();
        #[cfg(all(test, feature = "std"))]
        wiped_probe::record(self.0 == F::ZERO);
    }
}

/// Test-only record of every [`Wiped`] drop on this thread.
#[cfg(all(test, feature = "std"))]
pub(crate) mod wiped_probe {
    use core::cell::Cell;

    std::thread_local! {
        static DROPS: Cell<usize> = const { Cell::new(0) };
        static DIRTY: Cell<usize> = const { Cell::new(0) };
    }

    pub(crate) fn record(clear: bool) {
        DROPS.with(|c| c.set(c.get() + 1));
        if !clear {
            DIRTY.with(|c| c.set(c.get() + 1));
        }
    }

    /// Clears the record. Call at the start of a test.
    pub(crate) fn reset() {
        DROPS.with(|c| c.set(0));
        DIRTY.with(|c| c.set(0));
    }

    /// `(drops, drops that found their value not zero)` since [`reset`].
    pub(crate) fn snapshot() -> (usize, usize) {
        (DROPS.with(Cell::get), DIRTY.with(Cell::get))
    }
}

/// A secret-derived temporary (a scalar's bytes, its digits, a selected
/// entry), wiped when it leaves scope, on every exit, by the
/// value's own [`Wipe`]. The test build records at each drop whether the
/// value was clear after the wipe ([`secret_probe`]).
///
/// Every scalar multiplication on a secret scalar holds its scalar's bytes,
/// the recoded digits and the selected entry in one of these, on every
/// backend: without `std` nothing scrubs the stack after the operation, and
/// the portable multiplication, the prepared key's and the AVX-512 IFMA ones
/// used to leave the whole scalar, as bytes and as digits, in their dead
/// frames (docs/CONSTANT_TIME.md, "The scalar and the entry in the
/// multiplications' frames"). Like [`Wiped`], it wipes this variable's
/// storage only, not copies the compiler made elsewhere.
///
/// Portable, so without `unsafe`: the wipe is the value's [`Wipe`], where
/// the version that was private to the x86-64 assembly wrote every byte
/// with a volatile store.
pub(crate) struct Secret<T: Wipe>(T);

impl<T: Wipe> Secret<T> {
    #[inline(always)]
    pub(crate) fn new(value: T) -> Self {
        Self(value)
    }
}

impl<T: Wipe> core::ops::Deref for Secret<T> {
    type Target = T;
    #[inline(always)]
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Wipe> core::ops::DerefMut for Secret<T> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: Wipe> Drop for Secret<T> {
    fn drop(&mut self) {
        self.0.wipe();
        #[cfg(all(test, feature = "std"))]
        secret_probe::record(self.0.is_clear());
    }
}

/// A value [`Secret`] can hold: one it can overwrite with zeros, in place,
/// by stores the optimiser keeps.
pub(crate) trait Wipe {
    /// Overwrite every word with zeros.
    fn wipe(&mut self);
    /// Whether every word is zero, for [`secret_probe`].
    #[cfg(all(test, feature = "std"))]
    fn is_clear(&self) -> bool;
}

/// A scalar's encoding ([`Field::to_bytes`]) for a [`Secret`] slot, wiped by
/// [`ic_core::Zeroize`], volatile stores and a fence. A wrapper because the
/// encoding's type is generic, known only as `AsMut<[u8]>`.
#[derive(Clone, Copy)]
pub(crate) struct Encoded<B>(pub(crate) B);

impl<B: AsRef<[u8]>> AsRef<[u8]> for Encoded<B> {
    #[inline(always)]
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<B: AsRef<[u8]> + AsMut<[u8]>> Wipe for Encoded<B> {
    #[inline]
    fn wipe(&mut self) {
        ic_core::Zeroize::zeroize(self.0.as_mut());
    }
    #[cfg(all(test, feature = "std"))]
    fn is_clear(&self) -> bool {
        self.0.as_ref().iter().all(|&b| b == 0)
    }
}

/// Signed digits. `ic_core` has no `Zeroize` for `i8`, and this crate has no
/// `unsafe` outside the x86-64 assembly to make one; so plain stores of zero,
/// then the array's address into `black_box`, whose memory-clobbering block
/// might read it, so the stores cannot be dropped as dead. The address is
/// all it stores, as for [`ScanMasks`].
impl<const N: usize> Wipe for [i8; N] {
    #[inline]
    fn wipe(&mut self) {
        for d in self.iter_mut() {
            *d = 0;
        }
        core::hint::black_box(&mut *self);
    }
    #[cfg(all(test, feature = "std"))]
    fn is_clear(&self) -> bool {
        self.iter().all(|&d| d == 0)
    }
}

/// Plain limbs, as [`Field::from_bytes`] decodes them: wiped by
/// [`ic_core::Zeroize`], volatile stores and a fence.
impl<const N: usize> Wipe for [u64; N] {
    #[inline]
    fn wipe(&mut self) {
        ic_core::Zeroize::zeroize(self);
    }
    #[cfg(all(test, feature = "std"))]
    fn is_clear(&self) -> bool {
        self.iter().all(|&w| w == 0)
    }
}

/// Test-only record of every [`Secret`] drop on this thread.
#[cfg(all(test, feature = "std"))]
pub(crate) mod secret_probe {
    use core::cell::Cell;

    std::thread_local! {
        static DROPS: Cell<usize> = const { Cell::new(0) };
        static DIRTY: Cell<usize> = const { Cell::new(0) };
    }

    pub(crate) fn record(clear: bool) {
        DROPS.with(|c| c.set(c.get() + 1));
        if !clear {
            DIRTY.with(|c| c.set(c.get() + 1));
        }
    }

    /// Clears the record. Call at the start of a test.
    pub(crate) fn reset() {
        DROPS.with(|c| c.set(0));
        DIRTY.with(|c| c.set(0));
    }

    /// `(drops, drops that found their value not clear)` since [`reset`].
    pub(crate) fn snapshot() -> (usize, usize) {
        (DROPS.with(Cell::get), DIRTY.with(Cell::get))
    }
}

/// Generate a constant-time Montgomery residue ring.
///
/// `$limbs` is the width in 64-bit words and `$bytes` is the width of the
/// canonical encoding. They are passed separately because they are not always
/// related by a factor of eight: P-521 is 66 bytes in nine limbs. Both are
/// explicit because Rust cannot yet compute one from the other in a type
/// position.
#[macro_export]
#[doc(hidden)]
///
/// A field may name its own `mul`, `square`, `invert`, `add` and `sub`, each a
/// function on `[u64; $limbs]` computing exactly what the generic one does, for
/// a modulus whose shape allows something faster; P-256's coordinate field
/// does. The compile-time constants always use the generic multiplication.
macro_rules! mont_field {
    ($name:ident, $limbs:literal, $bytes:literal, $modulus:expr, $doc:literal) => {
        $crate::mont_field!(
            @define $name, $limbs, $bytes, $modulus, $doc,
            mul = Self::mont_mul_raw,
            square = Self::mont_square_raw,
            invert = Self::invert_raw,
            add = Self::add_raw,
            sub = Self::sub_raw
        );
    };
    ($name:ident, $limbs:literal, $bytes:literal, $modulus:expr, $doc:literal,
     mul = $mul:expr, square = $square:expr, invert = $invert:expr,
     add = $add:expr, sub = $sub:expr) => {
        $crate::mont_field!(
            @define $name, $limbs, $bytes, $modulus, $doc,
            mul = $mul, square = $square, invert = $invert, add = $add, sub = $sub
        );
    };
    (@define $name:ident, $limbs:literal, $bytes:literal, $modulus:expr, $doc:literal,
     mul = $mul:expr, square = $square:expr, invert = $invert:expr,
     add = $add:expr, sub = $sub:expr) => {
        #[doc = $doc]
        ///
        /// Values are held in Montgomery form (`a * R mod m`). Arithmetic is
        /// branch-free and carries no data-dependent memory access.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(transparent)]
        pub struct $name(pub [u64; $limbs]);

        impl $name {
            /// The modulus, as little-endian 64-bit limbs.
            pub const MODULUS: [u64; $limbs] = $modulus;
            /// `R^2 mod m`, for conversion into Montgomery form.
            const R2: [u64; $limbs] = $crate::nist::arith::compute_r2($modulus);
            /// `-m^-1 mod 2^64`.
            const NEG_INV: u64 = $crate::nist::arith::compute_neg_inv($modulus[0]);

            /// Montgomery multiplication up to its last step: `t - m`, `t`,
            /// and whether the first is the answer. [`Self::mont_mul_raw`] and
            /// [`Self::mont_mul_const`] make that choice, one with a barrier
            /// and one without, so the arithmetic exists once -- per word size;
            /// see `mont_mul`.
            #[inline(always)]
            const fn mont_mul_parts(
                a: [u64; $limbs],
                b: [u64; $limbs],
            ) -> ([u64; $limbs], [u64; $limbs], u64) {
                $crate::nist::arith::mont_mul(a, b, Self::MODULUS, Self::NEG_INV)
            }

            /// Montgomery multiplication, constant time: the final subtraction
            /// is chosen through [`select_ct`]($crate::nist::arith::select_ct).
            #[inline]
            fn mont_mul_raw(a: [u64; $limbs], b: [u64; $limbs]) -> [u64; $limbs] {
                let (reduced, lo, need) = Self::mont_mul_parts(a, b);
                $crate::nist::arith::select_ct(need.wrapping_neg(), reduced, lo)
            }

            /// `a + b mod m`, the generic way.
            #[inline]
            #[allow(dead_code)]
            fn add_raw(a: [u64; $limbs], b: [u64; $limbs]) -> [u64; $limbs] {
                let (sum, carry) = $crate::nist::arith::adc(a, b);
                let (reduced, borrow) = $crate::nist::arith::sbb(sum, Self::MODULUS);
                let need = carry | (1 - borrow);
                $crate::nist::arith::select_ct(need.wrapping_neg(), reduced, sum)
            }

            /// `a - b mod m`, the generic way.
            #[inline]
            #[allow(dead_code)]
            fn sub_raw(a: [u64; $limbs], b: [u64; $limbs]) -> [u64; $limbs] {
                let (diff, borrow) = $crate::nist::arith::sbb(a, b);
                // On borrow, add the modulus back: add `m & mask`, which is `m`
                // or zero. Adding the modulus as a constant and then selecting
                // let the compiler specialise the carry chain around its limbs
                // -- P-256's are 0 and 2^32 - 1 -- into selects, which
                // Cortex-M0 compiles to branches on the borrow. Masking behind
                // the barrier leaves it nothing to specialise, and is one
                // addition where that was an addition and a selection.
                let mask = ic_core::ct::value_barrier(borrow.wrapping_neg());
                let mut m = Self::MODULUS;
                for limb in m.iter_mut() {
                    *limb &= mask;
                }
                let (fixed, _) = $crate::nist::arith::adc(diff, m);
                fixed
            }

            /// Montgomery squaring, the generic way: a multiplication.
            #[inline]
            #[allow(dead_code)]
            fn mont_square_raw(a: [u64; $limbs]) -> [u64; $limbs] {
                Self::mont_mul_raw(a, a)
            }

            /// `a^(m-2)`, the inverse by Fermat, through [`Self::pow`].
            #[allow(dead_code)]
            fn invert_raw(a: [u64; $limbs]) -> [u64; $limbs] {
                // m - 2
                let mut two = [0u64; $limbs];
                two[0] = 2;
                let (exp, _) = $crate::nist::arith::sbb(Self::MODULUS, two);
                Self(a).pow(&exp).0
            }

            /// Montgomery multiplication for compile-time constants only.
            ///
            /// `const`, so it cannot use the barrier [`Self::mont_mul_raw`] does,
            /// and must not be used on a secret. Anything that is not a
            /// constant cannot call it by accident in a `const` item, and
            /// anything at runtime has no reason to.
            const fn mont_mul_const(a: [u64; $limbs], b: [u64; $limbs]) -> [u64; $limbs] {
                let (reduced, lo, need) = Self::mont_mul_parts(a, b);
                $crate::nist::arith::select(need.wrapping_neg(), reduced, lo)
            }

            /// Convert a plain integer into Montgomery form, in constant time.
            pub fn to_mont(limbs: [u64; $limbs]) -> Self {
                Self(Self::mont_mul_raw(limbs, Self::R2))
            }

            /// [`Field::from_bytes`] before its scrub. Never inlined, so
            /// that everything it holds is below the caller's frame, where
            /// the scrub reaches: the plain limbs, held in a `Secret` and
            /// wiped on both ways out (docs/CONSTANT_TIME.md, "The scalar
            /// and the entry in the multiplications' frames"); the copy of
            /// them that the conversion into Montgomery form keeps in its own
            /// frame, which LLVM takes the multiplicand from (`mulq
            /// 48(%rsp)` in P-384's `to_mont`), and which nothing wipes; and
            /// the caller's callee-saved registers, which hold the limbs
            /// here and are restored before the scrub runs, whose own saves
            /// of them would otherwise keep a limb (P-521's, `rdi`, saved by
            /// the scrub's `rep stosb`).
            #[inline(never)]
            fn from_bytes_unscrubbed(
                bytes: &<Self as $crate::nist::arith::Field>::Bytes,
            ) -> Option<Self> {
                let limbs = $crate::nist::arith::Secret::new(
                    $crate::nist::arith::from_be_bytes::<$limbs>(bytes.as_ref()),
                );
                let (_, borrow) = $crate::nist::arith::sbb(*limbs, Self::MODULUS);
                if borrow == 0 {
                    return None;
                }
                Some(Self::to_mont(*limbs))
            }

            /// [`Self::to_mont`] for a curve constant, evaluated at compile
            /// time. Not for secrets: it skips the barrier `to_mont` has.
            pub const fn to_mont_const(limbs: [u64; $limbs]) -> Self {
                Self(Self::mont_mul_const(limbs, Self::R2))
            }

            /// Convert out of Montgomery form, in constant time.
            pub fn from_mont(&self) -> [u64; $limbs] {
                let mut one = [0u64; $limbs];
                one[0] = 1;
                Self::mont_mul_raw(self.0, one)
            }

            /// Repeated squaring, `self^(2^n)`.
            pub fn square_n(&self, n: usize) -> Self {
                let mut r = *self;
                for _ in 0..n {
                    r = <Self as $crate::nist::arith::Field>::square(&r);
                }
                r
            }

            /// Exponentiation with a fixed four-bit window, branch-free in the
            /// exponent as well as the base.
            ///
            /// The exponent is always a public constant here (`m - 2` for
            /// inversion, `(p + 1) / 4` for square roots), but nothing below
            /// relies on that: every window costs four squarings and one
            /// multiplication whatever its bits, and its power is chosen from
            /// the table by reading all sixteen entries with conditional
            /// moves, never by indexing or branching on the exponent. An
            /// earlier square-and-multiply branched on each exponent bit, and
            /// Valgrind's secret-dependence harness reported that branch in
            /// the nonce inversion -- whether the compiler had folded the
            /// secret into the condition or the tool was imprecise, the cure
            /// is to have no such branch at all.
            ///
            /// One multiplication per four bits, where square-and-multiply
            /// made one per set bit: nearly one per bit for an `m - 2` that is
            /// mostly ones.
            pub fn pow(&self, exponent: &[u64; $limbs]) -> Self {
                use $crate::nist::arith::Field as _;
                // table[i] = self^i.
                let mut table = [<Self as $crate::nist::arith::Field>::ONE; 16];
                table[1] = *self;
                for i in 2..16 {
                    table[i] = table[i - 1].mul(self);
                }
                // The window's power, by a scan with conditional moves.
                let select = |nibble: u64| {
                    let mut out = <Self as $crate::nist::arith::Field>::ZERO;
                    {
                        let mut masks = $crate::nist::arith::ScanMasks::<16>::zeroed();
                        masks.set(nibble as u32, 0);
                        for (entry, &mask) in table.iter().zip(masks.get()) {
                            <Self as $crate::nist::arith::Field>::or_masked(&mut out, entry, mask);
                        }
                    }
                    out
                };
                let nibble = |i: usize| (exponent[i / 16] >> (4 * (i % 16))) & 0xf;
                let windows = 16 * $limbs;
                let mut result = select(nibble(windows - 1));
                for i in (0..windows - 1).rev() {
                    result = result.square().square().square().square();
                    result = result.mul(&select(nibble(i)));
                }
                result
            }
        }

        impl $crate::nist::arith::Field for $name {
            type Bytes = [u8; $bytes];

            const ZERO: Self = Self([0u64; $limbs]);
            const ONE: Self = Self(Self::mont_mul_const(
                {
                    let mut one = [0u64; $limbs];
                    one[0] = 1;
                    one
                },
                Self::R2,
            ));
            const MODULUS_BYTES: Self::Bytes =
                $crate::nist::arith::modulus_to_be_bytes::<$limbs, $bytes>(Self::MODULUS);

            #[inline]
            fn add(&self, other: &Self) -> Self {
                Self(($add)(self.0, other.0))
            }

            #[inline]
            fn sub(&self, other: &Self) -> Self {
                Self(($sub)(self.0, other.0))
            }

            #[inline]
            fn mul(&self, other: &Self) -> Self {
                Self(($mul)(self.0, other.0))
            }

            #[inline]
            fn square(&self) -> Self {
                Self(($square)(self.0))
            }

            #[inline]
            fn double(&self) -> Self {
                <Self as $crate::nist::arith::Field>::add(self, self)
            }

            #[inline]
            fn triple(&self) -> Self {
                let d = <Self as $crate::nist::arith::Field>::double(self);
                <Self as $crate::nist::arith::Field>::add(&d, self)
            }

            #[inline]
            fn neg(&self) -> Self {
                <Self as $crate::nist::arith::Field>::sub(
                    &<Self as $crate::nist::arith::Field>::ZERO,
                    self,
                )
            }

            fn invert(&self) -> Self {
                Self(($invert)(self.0))
            }

            fn from_bytes(bytes: &Self::Bytes) -> Option<Self> {
                // The plain limbs are the encoding's value: a private key's,
                // or an ECDSA nonce's, from `scalar_from_slice`. The decoding
                // is a call of its own, and the stack it used is scrubbed
                // when it returns (docs/CONSTANT_TIME.md, "Residue
                // follow-ups").
                let value = Self::from_bytes_unscrubbed(bytes);
                ic_core::stack_scrub::<{ $crate::nist::arith::DECODE_SCRUB }>();
                value
            }

            #[inline]
            fn from_bytes_public(bytes: &Self::Bytes) -> Option<Self> {
                let limbs = $crate::nist::arith::from_be_bytes::<$limbs>(bytes.as_ref());
                let (_, borrow) = $crate::nist::arith::sbb(limbs, Self::MODULUS);
                if borrow == 0 {
                    return None;
                }
                Some(Self::to_mont(limbs))
            }

            fn from_bytes_reduced(bytes: &Self::Bytes) -> Self {
                let limbs: [u64; $limbs] = $crate::nist::arith::from_be_bytes(bytes.as_ref());
                let (reduced, borrow) = $crate::nist::arith::sbb(limbs, Self::MODULUS);
                let limbs = $crate::nist::arith::select_ct(borrow.wrapping_neg(), limbs, reduced);
                Self::to_mont(limbs)
            }

            fn to_bytes(&self) -> Self::Bytes {
                let limbs = self.from_mont();
                let mut out = [0u8; $bytes];
                $crate::nist::arith::to_be_bytes(&limbs, &mut out);
                out
            }

            #[cfg(test)]
            fn zero_bytes() -> Self::Bytes {
                [0u8; $bytes]
            }

            /// Each word, and their OR, behind a register barrier before the
            /// test, so that it is an `or` chain and a test in general
            /// registers. Without the barriers, LLVM tested the complete
            /// addition's `h` and `r` in the vector unit (`pcmpeqd`, then
            /// `movmskps`, which Intel's data-operand-independent timing
            /// list does not name), in `ct_p256_mul_scalar_generic`; with
            /// the barrier on the OR alone it still built the OR there
            /// (`por`, `pshufd`, `movq`). Called once per complete addition
            /// or comparison, never in a multiplication's loop.
            #[inline]
            fn is_zero(&self) -> ic_core::ct::Choice {
                let mut acc = 0u64;
                for limb in self.0.iter() {
                    acc |= ic_core::ct::value_barrier(*limb);
                }
                let acc = ic_core::ct::value_barrier(acc);
                ic_core::ct::Choice::from_u8(((acc | acc.wrapping_neg()) >> 63) as u8).not()
            }

            #[inline]
            fn ct_eq(&self, other: &Self) -> ic_core::ct::Choice {
                let d = <Self as $crate::nist::arith::Field>::sub(self, other);
                <Self as $crate::nist::arith::Field>::is_zero(&d)
            }

            /// The mask, each word of `b` and each word written behind
            /// register barriers: the mask so it is not rewritten into a
            /// branch, the words so the select stays one word at a time (a
            /// vectorised one paired two registers' halves with `shufps`,
            /// which is not on Intel's data-operand-independent list).
            ///
            /// They were `black_box`, which stored each to the stack, so the
            /// last word of `b` -- of a secret-selected table entry, or of
            /// the accumulator -- stayed there after the call returned. Its
            /// memory clobber was also what kept the words apart: with only
            /// `b`'s words behind register barriers, LLVM paired them into
            /// SSE2 registers again. The barrier on each word written leaves
            /// it nothing to pair: every store is of a value it cannot see.
            #[inline]
            fn cmov(a: &mut Self, b: &Self, choice: ic_core::ct::Choice) {
                let mask = ic_core::ct::value_barrier((choice.unwrap_u8() as u64).wrapping_neg());
                for (x, y) in a.0.iter_mut().zip(b.0.iter()) {
                    let v = *x ^ (mask & (*x ^ ic_core::ct::value_barrier(*y)));
                    *x = ic_core::ct::value_barrier(v);
                }
            }

            /// Each word and their OR behind register barriers, as in
            /// `is_zero`, so that the test is an `or` chain in general
            /// registers. The mask itself still goes behind the caller's
            /// barrier. Without these, LLVM tested the words in the vector
            /// unit (`pcmpeqd`, `movmskps`): P-384's accumulator in
            /// `p384_x86::ladder_add` and P-256's window in the BMI2+ADX
            /// build, Brainpool P-512's `z` in `Point::add_unequal` in the
            /// default one.
            #[inline]
            fn zero_mask(&self) -> u64 {
                let mut acc = 0u64;
                for limb in self.0.iter() {
                    acc |= ic_core::ct::value_barrier(*limb);
                }
                let acc = ic_core::ct::value_barrier(acc);
                // 1 if any bit is set, so 0 - 1 for zero and 1 - 1 otherwise.
                ((acc | acc.wrapping_neg()) >> 63).wrapping_sub(1)
            }

            #[inline]
            fn select_mask(mask: u64, a: &Self, b: &Self) -> Self {
                Self($crate::nist::arith::select(mask, a.0, b.0))
            }

            #[inline]
            fn negate_masked(&mut self, mask: u64) {
                // Every value here is below p, so `p - self` never borrows;
                // it is p for zero, whose negation is zero, so zero keeps
                // itself. One subtraction from a constant, and a selection
                // limb by limb.
                // The OR behind a barrier before the test, as `zero_mask`'s
                // callers have it: otherwise LLVM tests it in the vector unit
                // (`pcmpeqd`, `movmskps`) where the limbs arrive from a scan.
                let mut any = 0u64;
                for limb in self.0.iter() {
                    any |= *limb;
                }
                let any = ic_core::ct::value_barrier(any);
                let nonzero =
                    ic_core::ct::value_barrier(((any | any.wrapping_neg()) >> 63).wrapping_neg());
                let negate = ic_core::ct::value_barrier(mask & nonzero);
                let (diff, _) = $crate::nist::arith::sbb(Self::MODULUS, self.0);
                self.0 = $crate::nist::arith::select(negate, diff, self.0);
            }

            #[inline]
            fn or_masked(a: &mut Self, b: &Self, mask: u64) {
                for (x, y) in a.0.iter_mut().zip(b.0.iter()) {
                    *x |= y & mask;
                }
            }

            #[inline]
            fn is_odd(&self) -> ic_core::ct::Choice {
                ic_core::ct::Choice::from_u8((self.from_mont()[0] & 1) as u8)
            }

            #[inline]
            fn wipe(&mut self) {
                ic_core::Zeroize::zeroize(&mut self.0);
            }
        }
    };
}

/// Square root by `a^((p+1)/4)`, valid only when `p = 3 mod 4`.
///
/// Both P-256 and P-384 satisfy that, which is why neither needs the general
/// Tonelli-Shanks algorithm. The caller must square the result to confirm the
/// input was a quadratic residue; this returns a candidate either way.
pub fn sqrt_p3mod4<F: Field, const N: usize>(
    x: &F,
    modulus: [u64; N],
    pow: impl Fn(&F, &[u64; N]) -> F,
) -> F {
    let mut one = [0u64; N];
    one[0] = 1;
    let (sum, _) = adc(modulus, one);
    // (p + 1) / 4
    let mut exp = [0u64; N];
    let mut i = 0;
    while i < N {
        let lo = sum[i] >> 2;
        let hi = if i + 1 < N { sum[i + 1] << 62 } else { 0 };
        exp[i] = lo | hi;
        i += 1;
    }
    pow(x, &exp)
}

// Bounded proofs for Kani; see the module. They keep a ghost log of the
// products in `static mut`s, which no ordinary build compiles.
#[cfg(kani)]
#[allow(unsafe_code)]
mod proofs;

#[cfg(test)]
mod tests {
    use super::*;

    /// Each index sets exactly the entry `index - offset`, or none when it
    /// is out of range; and dropping the masks leaves zeros where they were.
    #[test]
    #[allow(unsafe_code)]
    fn scan_masks_are_one_hot_and_wiped_on_drop() {
        for offset in [0u32, 1] {
            for index in 0u32..=20 {
                let mut slot = core::mem::MaybeUninit::new(ScanMasks::<16>::zeroed());
                // SAFETY: `slot` was initialised on the line above.
                let masks = unsafe { slot.assume_init_mut() };
                masks.set(index, offset);
                for (i, &m) in masks.get().iter().enumerate() {
                    let want = if i as u32 + offset == index {
                        u64::MAX
                    } else {
                        0
                    };
                    assert_eq!(m, want, "index {index}, offset {offset}, entry {i}");
                }
                // SAFETY: `slot` holds an initialised value that is dropped
                // once, here, and not read as a `ScanMasks` afterwards.
                unsafe { slot.assume_init_drop() };
                // SAFETY: the storage is still `slot`'s, and every bit
                // pattern is a valid `[u64; 16]`.
                let left: [u64; 16] = unsafe { core::mem::transmute_copy(&slot) };
                assert_eq!(left, [0u64; 16], "index {index}, offset {offset}");
            }
        }
    }

    #[test]
    fn newton_inverse_satisfies_its_defining_equation() {
        for m0 in [
            0xffff_ffff_ffff_ffffu64,
            0xf3b9_cac2_fc63_2551,
            0x0000_0000_ffff_ffff,
            0xecec_196a_ccc5_2973,
        ] {
            // m * (-m^-1) == -1 mod 2^64
            assert_eq!(m0.wrapping_mul(compute_neg_inv(m0)), u64::MAX, "{m0:#x}");
        }
    }

    #[test]
    fn carry_and_borrow_propagate() {
        let (sum, carry) = adc([u64::MAX, 0], [1u64, 0]);
        assert_eq!(sum, [0, 1]);
        assert_eq!(carry, 0);

        let (sum, carry) = adc([u64::MAX, u64::MAX], [1u64, 0]);
        assert_eq!(sum, [0, 0]);
        assert_eq!(carry, 1);

        let (diff, borrow) = sbb([0u64, 1], [1u64, 0]);
        assert_eq!(diff, [u64::MAX, 0]);
        assert_eq!(borrow, 0);

        let (diff, borrow) = sbb([0u64, 0], [1u64, 0]);
        assert_eq!(diff, [u64::MAX, u64::MAX]);
        assert_eq!(borrow, 1);
    }

    /// The 32-bit-word arithmetic against the 64-bit, on every modulus this
    /// crate uses. They must agree bit for bit, since both are Montgomery
    /// multiplication with the same `R`; `ic_limb32` then runs every NIST vector
    /// through the narrow one.
    #[test]
    fn narrow_words_agree_with_wide() {
        use crate::nist::point::Curve;
        fn case<const N: usize>(m: [u64; N], seed: u64) -> usize {
            let neg_inv = compute_neg_inv(m[0]);
            // Operands below m from a counter through SplitMix64, plus the
            // edges: 0, 1, m - 1, and all ones where the width allows it.
            let mut state = seed;
            let mut next = || {
                state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^ (z >> 31)
            };
            let mut ops = std::vec::Vec::new();
            let mut one = [0u64; N];
            one[0] = 1;
            ops.push([0u64; N]);
            ops.push(one);
            ops.push(wide::sbb(m, one).0);
            ops.push([u64::MAX; N]);
            for _ in 0..12 {
                let mut x = [0u64; N];
                for limb in x.iter_mut() {
                    *limb = next();
                }
                // Below m, by taking the top limb below m's.
                x[N - 1] %= m[N - 1].max(1);
                ops.push(x);
            }
            let mut checked = 0;
            for a in &ops {
                for b in &ops {
                    assert_eq!(wide::adc(*a, *b), narrow::adc(*a, *b), "adc");
                    assert_eq!(wide::sbb(*a, *b), narrow::sbb(*a, *b), "sbb");
                    assert_eq!(
                        wide::mont_mul(*a, *b, m, neg_inv),
                        narrow::mont_mul(*a, *b, m, neg_inv),
                        "mont_mul"
                    );
                    checked += 1;
                }
            }
            checked
        }
        let checked = case(<crate::p256::P256 as Curve>::Field::MODULUS, 1)
            + case(<crate::p256::P256 as Curve>::Scalar::MODULUS, 2)
            + case(<crate::p384::P384 as Curve>::Field::MODULUS, 3)
            + case(<crate::p384::P384 as Curve>::Scalar::MODULUS, 4)
            + case(<crate::p521::P521 as Curve>::Field::MODULUS, 5)
            + case(<crate::p521::P521 as Curve>::Scalar::MODULUS, 6);
        assert_eq!(checked, 6 * 16 * 16);
    }

    /// `negate_masked` is `neg` under all ones and nothing under zero, on
    /// zero (whose negation is zero, not p), one, `p - 1` and values spread
    /// over the field, on fields of four, six, eight and nine limbs.
    fn negate_masked_agrees_with_neg<F: Field>() {
        let mut values = std::vec![F::ZERO, F::ONE, F::ONE.neg()];
        let mut state = 0x243f_6a88_85a3_08d3u64;
        let mut x = F::ONE;
        for _ in 0..64 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            x = x.mul(&x.add(&F::ONE)).add(&F::ONE);
            if state >> 63 == 1 {
                x = x.neg();
            }
            values.push(x);
        }
        for v in values {
            let mut n = v;
            n.negate_masked(u64::MAX);
            assert_eq!(n, v.neg(), "{v:?}");
            let mut k = v;
            k.negate_masked(0);
            assert_eq!(k, v, "{v:?}");
        }
    }

    #[test]
    fn negate_masked_is_a_conditional_neg() {
        negate_masked_agrees_with_neg::<crate::p256::Fp>();
        negate_masked_agrees_with_neg::<crate::p256::Fn>();
        negate_masked_agrees_with_neg::<crate::p384::Fp>();
        negate_masked_agrees_with_neg::<crate::p384::Fn>();
        negate_masked_agrees_with_neg::<crate::p521::Fp>();
        #[cfg(not(ic_approved_only))]
        negate_masked_agrees_with_neg::<crate::brainpool::p512r1::Fp>();
    }

    #[test]
    fn select_is_branch_free_and_correct() {
        assert_eq!(select(u64::MAX, [1u64, 2], [3u64, 4]), [1, 2]);
        assert_eq!(select(0, [1u64, 2], [3u64, 4]), [3, 4]);
    }
}
