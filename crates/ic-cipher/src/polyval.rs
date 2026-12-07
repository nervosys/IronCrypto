//! POLYVAL, the universal hash underneath AES-GCM-SIV (RFC 8452 section 3).
//!
//! POLYVAL and GHASH are the same field with the bits written down in opposite
//! orders. GHASH reads a 16-byte block as a polynomial with the most
//! significant coefficient first; POLYVAL reads it least-significant first, and
//! reduces modulo `x^128 + x^127 + x^126 + x^121 + 1` instead of GHASH's
//! `x^128 + x^7 + x^2 + x + 1`. The two polynomials are each other's reverse,
//! which is why the same hardware instruction serves both.
//!
//! # Two implementations, on purpose
//!
//! RFC 8452 Appendix A states the relationship exactly:
//!
//! ```text
//! POLYVAL(H, X_1, ..., X_n) =
//!     ByteReverse(GHASH(mulX_GHASH(ByteReverse(H)),
//!                       ByteReverse(X_1), ..., ByteReverse(X_n)))
//! ```
//!
//! So POLYVAL can be computed two entirely different ways: directly in its own
//! field, or by reversing bytes and borrowing GHASH. [`Polyval`] takes the
//! second, over [`crate::gcm`]'s GHASH: that GHASH is validated by the
//! published GCM vectors, and it runs on `PCLMULQDQ` (or `PMULL`) where the
//! CPU has them, eight blocks to a reduction. This module also implements the
//! first, the field arithmetic bit by bit, and the tests hold the two to each
//! other: agreement between them is real evidence rather than a round trip.
//!
//! It used to be the other way round, and AES-GCM-SIV ran at about 20 MiB/s,
//! the bit-serial multiply taking nearly all of it.
//!
//! # Constant time
//!
//! Both routes are free of tables and of branches on data: the GHASH they
//! borrow is the carry-less multiply or, without one, a bit-by-bit multiply
//! with masks, and the byte reversals and `mulX_GHASH` here are fixed
//! shuffles and a mask. A table-driven implementation would leak the key
//! through the cache.

use crate::gcm::Ghash;
use ic_core::Zeroize;

/// Block size, which is also the field element width.
pub const BLOCK_LEN: usize = 16;

/// Multiply two POLYVAL field elements: `a * b * x^-128`.
///
/// Both operands are little-endian: bit `i` of the 128-bit value is the
/// coefficient of `x^i`, and byte 0 holds bits 0 through 7.
///
/// The `x^-128` factor is POLYVAL's convention, and it is what makes this field
/// line up with GHASH's under byte reversal. It is applied here as 128 explicit
/// divisions by `x` after a full 256-bit carry-less product — the slow, obvious
/// way, chosen because the fast way is where implementations go wrong and the
/// cost is paid once per block either way.
#[cfg(test)]
pub(crate) fn reference_mul(a: &[u8; BLOCK_LEN], b: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
    let a0 = u64::from_le_bytes(a[0..8].try_into().unwrap());
    let a1 = u64::from_le_bytes(a[8..16].try_into().unwrap());
    let b0 = u64::from_le_bytes(b[0..8].try_into().unwrap());
    let b1 = u64::from_le_bytes(b[8..16].try_into().unwrap());

    // Carry-less product into 256 bits. `v` holds `a << i`, widened as it goes.
    let mut z = [0u64; 4];
    let mut v = [a0, a1, 0u64, 0u64];
    for i in 0..128 {
        let bit = if i < 64 {
            (b0 >> i) & 1
        } else {
            (b1 >> (i - 64)) & 1
        };
        let mask = 0u64.wrapping_sub(bit);
        for (zw, vw) in z.iter_mut().zip(v.iter()) {
            *zw ^= *vw & mask;
        }
        v[3] = (v[3] << 1) | (v[2] >> 63);
        v[2] = (v[2] << 1) | (v[1] >> 63);
        v[1] = (v[1] << 1) | (v[0] >> 63);
        v[0] <<= 1;
    }

    reduce(z)
}

/// `x^-1` in POLYVAL's field, as the high word of a little-endian 128-bit value.
///
/// Derived rather than recalled. The modulus is
/// `x^128 + x^127 + x^126 + x^121 + 1`, so in characteristic two
///
/// ```text
/// 1 = x^128 + x^127 + x^126 + x^121 = x * (x^127 + x^126 + x^125 + x^120)
/// ```
///
/// which makes `x^-1 = x^127 + x^126 + x^125 + x^120`. Bits 127, 126, 125 and
/// 120 sit at positions 63, 62, 61 and 56 of the high word, giving the constant
/// below. A different POLYVAL implementation will show a different constant
/// because it reduces a different way; this one belongs to division by `x`.
#[cfg(test)]
const X_INVERSE_HIGH: u64 = (1 << 63) | (1 << 62) | (1 << 61) | (1 << 56);

/// Multiply a 256-bit carry-less product by `x^-128`, reducing modulo POLYVAL's
/// polynomial.
#[cfg(test)]
fn reduce(mut acc: [u64; 4]) -> [u8; BLOCK_LEN] {
    for _ in 0..128 {
        // Divide by x: shift the whole 256-bit value right one bit, and fold
        // the coefficient that falls off the bottom back in as x^-1.
        let carry = acc[0] & 1;
        acc[0] = (acc[0] >> 1) | (acc[1] << 63);
        acc[1] = (acc[1] >> 1) | (acc[2] << 63);
        acc[2] = (acc[2] >> 1) | (acc[3] << 63);
        acc[3] >>= 1;
        acc[1] ^= 0u64.wrapping_sub(carry) & X_INVERSE_HIGH;
    }

    // After 128 divisions the value fits the low 128 bits.
    debug_assert_eq!(acc[2], 0, "reduction left a high word set");
    debug_assert_eq!(acc[3], 0, "reduction left a high word set");

    let mut out = [0u8; BLOCK_LEN];
    out[0..8].copy_from_slice(&acc[0].to_le_bytes());
    out[8..16].copy_from_slice(&acc[1].to_le_bytes());
    out
}

/// `ByteReverse` of RFC 8452 Appendix A.
#[inline]
fn byte_reverse(x: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
    let mut out = *x;
    out.reverse();
    out
}

/// `mulX_GHASH` of RFC 8452 Appendix A: multiply by `x` in GHASH's field,
/// where that is a right shift of the bit string with the reduction folded
/// into the first byte. Branch-free: `h` is the secret hash key.
fn mul_x_ghash(x: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
    let v = u128::from_be_bytes(*x);
    let carry = v & 1;
    let out = (v >> 1) ^ (0u128.wrapping_sub(carry) & (0xe1u128 << 120));
    out.to_be_bytes()
}

/// Blocks reversed per call into GHASH: enough for four of the eight-block
/// groups the carry-less kernels take, on the stack.
const BATCH: usize = 32;

/// The POLYVAL state on `PCLMULQDQ`: the accumulator in POLYVAL's own byte
/// order and the GHASH key's powers in GCM's, for `clmul::polyval_absorb8`
/// and `clmul::polyval_mul`, which take the identity's byte reversals into
/// the loads instead of doing them block by block.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
struct Clmul {
    /// `powers[i]` is `(mulX_GHASH(ByteReverse(H)))^(i+1)`, GCM's order.
    /// Only `powers[0]` until an input of eight blocks arrives: AES-GCM-SIV
    /// makes a new key for every message, and a short one never uses the
    /// rest.
    powers: [[u8; BLOCK_LEN]; 8],
    /// Whether `powers[1..]` has been computed.
    high_powers: bool,
    acc: [u8; BLOCK_LEN],
    /// The 512-bit kernel's tables, made on the first input long enough to
    /// use them, on a CPU with AVX-512 and VPCLMULQDQ.
    wide: Option<Wide>,
}

/// `modes_x86_asm::polyval_groups`'s multipliers: `twisted[i]` is the GHASH
/// key's power `16 - i`, byte-reversed and twisted (`gcm_x86_asm::twist`),
/// and `kara[i]` the XOR of its halves in both halves, as
/// `gcm_x86::HashKey` holds AES-GCM's.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
#[repr(C, align(64))]
struct Wide {
    twisted: [[u8; BLOCK_LEN]; 16],
    kara: [[u8; BLOCK_LEN]; 16],
    made: bool,
}

#[cfg(all(target_arch = "x86_64", feature = "std"))]
#[allow(unsafe_code)]
impl Wide {
    fn zeroed() -> Self {
        Wide {
            twisted: [[0u8; BLOCK_LEN]; 16],
            kara: [[0u8; BLOCK_LEN]; 16],
            made: false,
        }
    }

    /// The tables for the GHASH key `hg`, GCM's byte order, written in
    /// place (no copy of them is left in a returned temporary):
    /// as `gcm_x86` builds its powers of `H` (`double`), for sixteen.
    #[target_feature(enable = "pclmulqdq,ssse3")]
    fn make(&mut self, hg: &[u8; BLOCK_LEN]) {
        use core::arch::x86_64::*;
        let swap = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
        // SAFETY: `hg` is 16 bytes; the load is unaligned.
        let hs = _mm_shuffle_epi8(
            unsafe { _mm_loadu_si128(hg.as_ptr() as *const __m128i) },
            swap,
        );
        let mut p = hs;
        for i in (0..16).rev() {
            if i < 15 {
                let (lo, mid, hi) = crate::clmul::product(p, hs);
                p = crate::clmul::reduce(lo, mid, hi);
            }
            let t = crate::gcm_x86_asm::twist(p);
            let k = _mm_xor_si128(t, _mm_shuffle_epi32::<0x4e>(t));
            // SAFETY: each destination is 16 bytes; the stores are unaligned.
            unsafe {
                _mm_storeu_si128(self.twisted[i].as_mut_ptr() as *mut __m128i, t);
                _mm_storeu_si128(self.kara[i].as_mut_ptr() as *mut __m128i, k);
            }
        }
        self.made = true;
    }

    fn wipe(&mut self) {
        for p in self.twisted.iter_mut().chain(self.kara.iter_mut()) {
            p.zeroize();
        }
        self.made = false;
    }
}

#[cfg(all(target_arch = "x86_64", feature = "std"))]
#[allow(unsafe_code)]
impl Clmul {
    /// The state for GHASH key `hg`. Callers check `has_ghash_clmul` first.
    fn new(hg: [u8; BLOCK_LEN]) -> Self {
        // The powers of the secret key H pass through vector registers;
        // cleared on the way out (`ic_core::vregs`).
        let _wipe = ic_core::vregs::Wipe::new();
        let mut powers = [[0u8; BLOCK_LEN]; 8];
        powers[0] = hg;
        Self {
            powers,
            high_powers: false,
            acc: [0u8; BLOCK_LEN],
            wide: None,
        }
    }

    /// `powers[1..]`, once.
    fn high_powers(&mut self) {
        if self.high_powers {
            return;
        }
        for i in 1..8 {
            let mut p = self.powers[i - 1];
            // SAFETY: only constructed after `has_ghash_clmul()` confirmed
            // `pclmulqdq` and `ssse3`.
            unsafe { crate::clmul::mul(&mut p, &self.powers[0]) };
            self.powers[i] = p;
        }
        self.high_powers = true;
    }

    fn update_padded(&mut self, mut data: &[u8]) {
        // The kernels leave powers of H and the accumulator in vector
        // registers, and so does making them: the powers above eight
        // blocks and the 512-bit kernel's tables are first computed here,
        // inside this scope. Cleared once per call (`ic_core::vregs`).
        let _wipe = ic_core::vregs::Wipe::new();
        // Groups of sixteen blocks on the 512-bit kernel, one reduction each.
        if data.len() >= 256 && crate::aes::vaes::available() {
            let w = self.wide.get_or_insert_with(Wide::zeroed);
            if !w.made {
                // SAFETY: as in `new`.
                unsafe { w.make(&self.powers[0]) };
            }
            let g = data.len() / 256;
            // SAFETY: `available()` confirmed AVX-512F, AVX-512BW and
            // VPCLMULQDQ; `data` has `g` groups of 256 bytes; `acc` is 16
            // bytes and the tables 256 each.
            unsafe {
                crate::modes_x86_asm::polyval_groups(
                    data.as_ptr(),
                    g,
                    self.acc.as_mut_ptr(),
                    w.twisted.as_ptr() as *const u8,
                    w.kara.as_ptr() as *const u8,
                )
            };
            data = &data[g * 256..];
        }
        let whole = data.len() - data.len() % (BLOCK_LEN * 8);
        if whole != 0 {
            self.high_powers();
            // SAFETY: as in `new`; `whole` is a multiple of 128 bytes.
            unsafe { crate::clmul::polyval_absorb8(&mut self.acc, &self.powers, &data[..whole]) };
        }
        for chunk in data[whole..].chunks(BLOCK_LEN) {
            // Padding in POLYVAL's order is zeros after the data.
            let mut block = [0u8; BLOCK_LEN];
            block[..chunk.len()].copy_from_slice(chunk);
            // SAFETY: as in `new`.
            unsafe { crate::clmul::polyval_mul(&mut self.acc, &block, &self.powers[0]) };
            if chunk.len() != BLOCK_LEN {
                block.zeroize();
            }
        }
    }

    fn wipe(&mut self) {
        self.acc.zeroize();
        for p in self.powers.iter_mut() {
            p.zeroize();
        }
        if let Some(w) = &mut self.wide {
            w.wipe();
        }
    }
}

// The carry-less state carries the 512-bit kernel's tables inline: AES-GCM-
// SIV makes a `Polyval` per message, on the stack, and boxing them would put
// an allocation on every message.
#[allow(clippy::large_enum_variant)]
enum Backend {
    /// GHASH under `mulX_GHASH(ByteReverse(H))`; its accumulator is the
    /// byte reversal of POLYVAL's.
    Ghash(Ghash),
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    Clmul(Clmul),
    /// What [`Polyval::finish`] leaves behind as it takes the state.
    Finished,
}

/// A POLYVAL accumulator.
///
/// Computed through RFC 8452 Appendix A's identity, over GCM's GHASH
/// multiply, which the published GCM vectors validate. On `PCLMULQDQ` it is
/// the carry-less kernels with the byte reversals folded into their loads,
/// eight blocks per reduction; elsewhere [`crate::gcm`]'s GHASH on reversed
/// blocks. The direct field arithmetic in this module's tests is the
/// independent oracle both are checked against.
pub struct Polyval {
    backend: Backend,
}

impl Polyval {
    /// Start with the hash key `h`.
    pub fn new(h: [u8; BLOCK_LEN]) -> Self {
        let mut hr = byte_reverse(&h);
        let mut hg = mul_x_ghash(&hr);
        hr.zeroize();
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if ic_core::cpu::has_ghash_clmul() {
            let backend = Backend::Clmul(Clmul::new(hg));
            hg.zeroize();
            return Self { backend };
        }
        let backend = Backend::Ghash(Ghash::new(hg));
        hg.zeroize();
        Self { backend }
    }

    /// The portable route even where `PCLMULQDQ` exists, for the tests that
    /// hold the two to each other.
    #[cfg(test)]
    pub(crate) fn new_portable(h: [u8; BLOCK_LEN]) -> Self {
        let hg = mul_x_ghash(&byte_reverse(&h));
        Self {
            backend: Backend::Ghash(Ghash::new(hg)),
        }
    }

    /// Absorb one whole block.
    pub fn update_block(&mut self, block: &[u8; BLOCK_LEN]) {
        self.update_padded(block);
    }

    /// Absorb a byte string, zero-padding the final partial block.
    pub fn update_padded(&mut self, data: &[u8]) {
        let ghash = match &mut self.backend {
            Backend::Ghash(g) => g,
            #[cfg(all(target_arch = "x86_64", feature = "std"))]
            Backend::Clmul(c) => return c.update_padded(data),
            Backend::Finished => return,
        };
        let mut buf = [0u8; BLOCK_LEN * BATCH];
        for group in data.chunks(BLOCK_LEN * BATCH) {
            let blocks = group.len().div_ceil(BLOCK_LEN);
            for (out, chunk) in buf.chunks_exact_mut(BLOCK_LEN).zip(group.chunks(BLOCK_LEN)) {
                // Pad first, then reverse: the zeros of a partial block are
                // its high bytes in POLYVAL's order. `out` is wiped below.
                out.fill(0);
                out[..chunk.len()].copy_from_slice(chunk);
                out.reverse();
            }
            ghash.update_padded(&buf[..blocks * BLOCK_LEN]);
        }
        buf.zeroize();
    }

    /// The accumulated value.
    pub fn finish(mut self) -> [u8; BLOCK_LEN] {
        // Taking the state moves the powers of H by value, through vector
        // registers in a build for an AVX-512 CPU (`-C target-cpu=x86-64-v4`,
        // where the residue test found them); cleared on the way out
        // (`ic_core::vregs`).
        let _wipe = ic_core::vregs::Wipe::new();
        match core::mem::replace(&mut self.backend, Backend::Finished) {
            // `Ghash` wipes itself as it drops, at the end of this arm.
            Backend::Ghash(mut g) => byte_reverse(&g.finalize()),
            #[cfg(all(target_arch = "x86_64", feature = "std"))]
            Backend::Clmul(mut c) => {
                let acc = c.acc;
                c.wipe();
                acc
            }
            Backend::Finished => [0u8; BLOCK_LEN],
        }
    }
}

/// The carry-less state's key powers and accumulator are wiped here; the
/// GHASH route's `Ghash` wipes its own.
impl Drop for Polyval {
    fn drop(&mut self) {
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if let Backend::Clmul(c) = &mut self.backend {
            c.wipe();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `ByteReverse` from RFC 8452 Appendix A.
    fn byte_reverse(x: &[u8; 16]) -> [u8; 16] {
        let mut out = [0u8; 16];
        for (i, b) in x.iter().enumerate() {
            out[15 - i] = *b;
        }
        out
    }

    /// `mulX_GHASH` from RFC 8452 Appendix A: multiply by x in GHASH's field.
    ///
    /// GHASH is big-endian in bit order, so "multiply by x" is a right shift of
    /// the bit string, with the reduction constant folded into the top byte.
    fn mul_x_ghash(x: &[u8; 16]) -> [u8; 16] {
        let mut out = [0u8; 16];
        let mut carry = 0u8;
        for i in 0..16 {
            let next = x[i] & 1;
            out[i] = (x[i] >> 1) | (carry << 7);
            carry = next;
        }
        if carry != 0 {
            out[0] ^= 0xe1;
        }
        out
    }

    /// POLYVAL computed the other way, through the validated GHASH.
    ///
    /// This is RFC 8452 Appendix A's identity, implemented over
    /// [`crate::gcm::portable_ghash_mul`], which the GCM vectors validate.
    fn polyval_via_ghash(h: &[u8; 16], blocks: &[[u8; 16]]) -> [u8; 16] {
        let ghash_h = mul_x_ghash(&byte_reverse(h));
        let mut acc = [0u8; 16];
        for block in blocks {
            let reversed = byte_reverse(block);
            for (a, b) in acc.iter_mut().zip(reversed.iter()) {
                *a ^= *b;
            }
            crate::gcm::portable_ghash_mul(&mut acc, &ghash_h);
        }
        byte_reverse(&acc)
    }

    /// POLYVAL in its own field, by [`reference_mul`]: the route
    /// [`Polyval`] does not take.
    fn polyval_direct(h: &[u8; 16], blocks: &[[u8; 16]]) -> [u8; 16] {
        let mut acc = [0u8; 16];
        for block in blocks {
            for (a, b) in acc.iter_mut().zip(block.iter()) {
                *a ^= *b;
            }
            acc = reference_mul(&acc, h);
        }
        acc
    }

    /// The whole reason this module keeps POLYVAL's own field arithmetic
    /// beside the GHASH route: two independent routes to the same answer.
    /// The GHASH construction here is the portable one, so on a CPU with a
    /// carry-less multiply this also holds the accelerated path to it.
    #[test]
    fn polyval_matches_the_ghash_construction() {
        // A small deterministic generator, so a failure is reproducible.
        let mut state = 0x243f_6a88_85a3_08d3u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        for count in 0..12usize {
            let mut h = [0u8; 16];
            h[0..8].copy_from_slice(&next().to_le_bytes());
            h[8..16].copy_from_slice(&next().to_le_bytes());

            let mut blocks = Vec::new();
            for _ in 0..count {
                let mut b = [0u8; 16];
                b[0..8].copy_from_slice(&next().to_le_bytes());
                b[8..16].copy_from_slice(&next().to_le_bytes());
                blocks.push(b);
            }

            let mut p = Polyval::new(h);
            for b in &blocks {
                p.update_block(b);
            }
            let direct = p.finish();
            let via = polyval_via_ghash(&h, &blocks);
            assert_eq!(
                direct, via,
                "POLYVAL disagreed with the GHASH construction at {count} blocks"
            );
            assert_eq!(
                direct,
                polyval_direct(&h, &blocks),
                "POLYVAL disagreed with the field arithmetic at {count} blocks"
            );
        }
    }

    /// Edge cases the random inputs above are unlikely to reach.
    #[test]
    fn polyval_handles_degenerate_inputs() {
        let zero = [0u8; 16];
        let mut one = [0u8; 16];
        one[0] = 1;

        for h in [zero, one, [0xffu8; 16]] {
            for blocks in [vec![], vec![zero], vec![one, zero], vec![[0xffu8; 16]; 3]] {
                let mut p = Polyval::new(h);
                for b in &blocks {
                    p.update_block(b);
                }
                let got = p.finish();
                assert_eq!(got, polyval_via_ghash(&h, &blocks));
                assert_eq!(got, polyval_direct(&h, &blocks));
            }
        }
    }

    #[test]
    fn padding_matches_explicit_blocks() {
        let h = [0x42u8; 16];
        let data = b"a partial final block";

        let mut padded = Polyval::new(h);
        padded.update_padded(data);

        let mut explicit = Polyval::new(h);
        for chunk in data.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            explicit.update_block(&block);
        }
        assert_eq!(padded.finish(), explicit.finish());
    }
}
