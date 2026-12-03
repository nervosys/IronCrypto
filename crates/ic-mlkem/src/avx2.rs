//! ML-KEM's arithmetic with AVX2, sixteen coefficients to a register: the
//! calls into the generated kernels of [`crate::avx2_kernels`] for the
//! routines that see secrets, and intrinsics for the two that see only
//! public data.
//!
//! # Bit for bit, not merely equivalent
//!
//! Every routine here computes exactly the integers its scalar counterpart in
//! [`crate::poly`], [`crate::encode`] or [`crate::sample`] does, in every
//! coefficient, not just the same values modulo `q`, so the tests demand
//! equality with the portable code on every input rather than agreement after
//! normalisation. How the kernels do it, and how that is checked before they
//! are written, is in `scripts/gen_mlkem_avx2.py`.
//!
//! # The calls
//!
//! The forward transform's first three layers pair whole registers 128, 64
//! and 32 coefficients apart: `ntt_top` runs them on one group of eight
//! registers `i, i + 2, .., i + 14`, called for `i = 0, 1`; `ntt_bottom` the
//! other four layers and the final reduction, on the whole polynomial. The
//! inverse is the same in reverse, its scaling in `inv_ntt_top`. Every other
//! routine is one call over the whole polynomial; compression is one kernel
//! per width ML-KEM uses (1, 4, 5, 10 and 11), the scalar function for any
//! other. Each kernel is one straight-line `asm!` block, so the loops are
//! here, over public counts, and a proof of a kernel covers every call.
//!
//! # Bounds
//!
//! Each kernel is proved, by the generator, for the input bounds its proof
//! map states (`scripts/mlkem_avx2_proof_map/`), and they are what the
//! callers keep to: the forward transform's coefficients at most `q` in
//! magnitude, the inverse's below `2^14`, base multiplication's operands at
//! most `q` and its accumulator at most `8q`, compression's input in
//! `[0, q)`, additions' operands below `2^14`; the reductions take anything.
//! `docs/CONSTANT_TIME.md` ("ML-KEM's AVX2 kernels as generated assembly")
//! follows every caller. Outside them the result is still the intrinsics'
//! and the portable code's integers, sums wrapping, but no longer what the
//! proof states.
//!
//! # Safety
//!
//! The kernels need AVX2, which [`crate::poly`] establishes once through
//! `avx2()` before calling any of these. Every pointer handed to a kernel
//! points into the arrays the references name, with as many elements after it
//! as the kernel's `# Safety` section asks for: a group at `16 i` reaches
//! `16 i + 240 <= 256`, every other call takes whole arrays.
//!
//! # Constant time
//!
//! No branch and no memory index in the kernels or their calls depends on a
//! coefficient: the loops run a fixed number of times and every address is a
//! pointer plus a constant. The kernels' instructions are integer-domain AVX2
//! ones. `vpmullw`, `vpmulhw` and `vpmulld` are on Intel's MCDT list; their
//! guard, `ic_core::mcdt::Guard`, and the clear of the vector registers they
//! leave behind, `ic_core::vregs::Wipe`, are held for each whole key
//! generation, encapsulation and decapsulation
//! (`crate::scheme::mcdt_and_wipe`), not here. `rej_uniform` indexes a table
//! by which candidates were accepted, which depends only on the public seed;
//! `all_below_q_12` reads the public encapsulation key.

use core::arch::x86_64::*;

use crate::avx2_kernels as k;
use crate::poly::{N, Q};

/// The forward NTT, as [`crate::poly::Poly::ntt`], final reduction included.
///
/// # Safety
///
/// The CPU must support AVX2.
pub(crate) unsafe fn ntt(c: &mut [i16; N]) {
    let p = c.as_mut_ptr();
    // SAFETY: AVX2, as the caller guarantees. `ntt_top` reads and writes 240
    // coefficients from its pointer, `16 i + 240 <= 256`; `ntt_bottom` the
    // whole array.
    unsafe {
        for i in 0..2 {
            k::ntt_top(p.add(16 * i));
        }
        k::ntt_bottom(p);
    }
}

/// The inverse NTT, as [`crate::poly::Poly::inv_ntt`], scaling included.
///
/// # Safety
///
/// The CPU must support AVX2.
pub(crate) unsafe fn inv_ntt(c: &mut [i16; N]) {
    let p = c.as_mut_ptr();
    // SAFETY: as in `ntt`, the same extents.
    unsafe {
        k::inv_ntt_bottom(p);
        for i in 0..2 {
            k::inv_ntt_top(p.add(16 * i));
        }
    }
}

/// `acc += a o b`, as `Poly::basemul_add`.
///
/// # Safety
///
/// The CPU must support AVX2.
pub(crate) unsafe fn basemul_add(acc: &mut [i16; N], a: &[i16; N], b: &[i16; N]) {
    // SAFETY: AVX2, as the caller guarantees; each pointer is a whole array of
    // 256 coefficients, and `acc` is a distinct array from `a` and `b`, as
    // `&mut` guarantees.
    unsafe { k::basemul_add(acc.as_mut_ptr(), a.as_ptr(), b.as_ptr()) };
}

/// `Compress_d` of every coefficient, by the scalar `compress`'s arithmetic,
/// `x` expected in `[0, q)` as for the scalar function: the kernel for `d`
/// if ML-KEM uses that width, the scalar function otherwise.
///
/// # Safety
///
/// The CPU must support AVX2.
#[inline]
pub(crate) unsafe fn compress(c: &[i16; N], d: u32, out: &mut [i16; N]) {
    let (o, a) = (out.as_mut_ptr(), c.as_ptr());
    // SAFETY: AVX2, as the caller guarantees; both pointers are whole arrays
    // of 256 coefficients, distinct as `&mut` guarantees.
    unsafe {
        match d {
            1 => k::compress_1(o, a),
            4 => k::compress_4(o, a),
            5 => k::compress_5(o, a),
            10 => k::compress_10(o, a),
            11 => k::compress_11(o, a),
            _ => {
                for (y, x) in out.iter_mut().zip(c.iter()) {
                    *y = crate::encode::compress(*x, d) as i16;
                }
            }
        }
    }
}

/// `ByteDecode_12`, with the reduction modulo `q`: `byte_decode(.., 12, ..)`
/// coefficient for coefficient.
///
/// # Safety
///
/// The CPU must support AVX2.
pub(crate) unsafe fn decode12(bytes: &[u8; 384], out: &mut [i16; N]) {
    // SAFETY: AVX2, as the caller guarantees; 384 readable bytes and 256
    // writable coefficients, distinct arrays.
    unsafe { k::decode12(out.as_mut_ptr(), bytes.as_ptr()) };
}

/// `SamplePolyCBD_2` of 128 bytes: `sample_poly_cbd(2, ..)` coefficient for
/// coefficient.
///
/// # Safety
///
/// The CPU must support AVX2.
pub(crate) unsafe fn cbd2(bytes: &[u8; 128], out: &mut [i16; N]) {
    // SAFETY: AVX2, as the caller guarantees; 128 readable bytes and 256
    // writable coefficients, distinct arrays.
    unsafe { k::cbd2(out.as_mut_ptr(), bytes.as_ptr()) };
}

/// `Poly::normalize`.
///
/// # Safety
///
/// The CPU must support AVX2.
pub(crate) unsafe fn normalize(c: &mut [i16; N]) {
    // SAFETY: AVX2, as the caller guarantees; the whole array.
    unsafe { k::normalize(c.as_mut_ptr()) };
}

/// `Poly::to_mont`: Montgomery multiplication by `2^32 mod q`.
///
/// # Safety
///
/// The CPU must support AVX2.
pub(crate) unsafe fn to_mont(c: &mut [i16; N]) {
    // SAFETY: AVX2, as the caller guarantees; the whole array.
    unsafe { k::to_mont(c.as_mut_ptr()) };
}

/// `Poly::add_assign`: `a += b`.
///
/// # Safety
///
/// The CPU must support AVX2.
pub(crate) unsafe fn add_assign(a: &mut [i16; N], b: &[i16; N]) {
    // SAFETY: AVX2, as the caller guarantees; whole arrays, distinct as `&mut`
    // guarantees.
    unsafe { k::add_assign(a.as_mut_ptr(), b.as_ptr()) };
}

/// `Poly::reduce`: Barrett-reduce every coefficient.
///
/// # Safety
///
/// The CPU must support AVX2.
pub(crate) unsafe fn reduce(c: &mut [i16; N]) {
    // SAFETY: AVX2, as the caller guarantees; the whole array.
    unsafe { k::reduce(c.as_mut_ptr()) };
}

/// For each eight-bit mask, the `pshufb` pattern that moves the sixteen-bit
/// lanes whose bits are set to the front, in order.
const fn compaction_table() -> [[u8; 16]; 256] {
    let mut t = [[0xffu8; 16]; 256];
    let mut m = 0;
    while m < 256 {
        let mut at = 0;
        let mut lane = 0;
        while lane < 8 {
            if (m >> lane) & 1 == 1 {
                t[m][at] = 2 * lane as u8;
                t[m][at + 1] = 2 * lane as u8 + 1;
                at += 2;
            }
            lane += 1;
        }
        m += 1;
    }
    t
}

static COMPACTION: [[u8; 16]; 256] = compaction_table();

/// Byte pattern that spreads 24 bytes, held as bytes 0..16 in the low half
/// and 8..24 in the high, into sixteen sixteen-bit words each holding one
/// twelve-bit candidate: candidate `2k` in bytes `3k, 3k+1` and `2k + 1` in
/// `3k + 1, 3k + 2`.
const SPREAD: [i8; 32] = [
    0, 1, 1, 2, 3, 4, 4, 5, 6, 7, 7, 8, 9, 10, 10, 11, //
    4, 5, 5, 6, 7, 8, 8, 9, 10, 11, 11, 12, 13, 14, 14, 15,
];

/// The rejection step of `SampleNTT`, sixteen candidates at a time:
/// `crate::sample::rej_uniform`'s result, from the same bytes.
///
/// Candidates below `q` are moved to the front of each half-register by a
/// shuffle looked up from the comparison's mask, and stored at the end of
/// what has been accepted so far. The lookup is indexed by which candidates
/// were accepted, and that depends only on the public seed `rho`; this
/// function never sees a secret. Whatever is left over -- the last few
/// coefficients, or a tail of the buffer shorter than 24 bytes -- goes
/// through the scalar function.
///
/// # Safety
///
/// The CPU must support AVX2.
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn rej_uniform(out: &mut [i16; N], mut filled: usize, buf: &[u8]) -> usize {
    let spread = _mm256_loadu_si256(SPREAD.as_ptr().cast());
    let twelve = _mm256_set1_epi16(0x0fff);
    let q = _mm256_set1_epi16(Q);
    let mut pos = 0;
    // Two stores of up to eight lanes each must fit below `N`.
    while filled + 16 <= N && pos + 24 <= buf.len() {
        // SAFETY: `pos + 24 <= buf.len()`, so both sixteen-byte loads, at
        // `pos` and `pos + 8`, are in bounds; they are unaligned.
        let (lo, hi) = unsafe {
            (
                _mm_loadu_si128(buf.as_ptr().add(pos).cast()),
                _mm_loadu_si128(buf.as_ptr().add(pos + 8).cast()),
            )
        };
        let f = _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(lo), hi);
        let f = _mm256_shuffle_epi8(f, spread);
        // Even words take their low twelve bits; odd words the twelve above
        // the low four.
        let f = _mm256_blend_epi16::<0xaa>(f, _mm256_srli_epi16::<4>(f));
        let f = _mm256_and_si256(f, twelve);
        let good = _mm256_cmpgt_epi16(q, f);
        let bits = _mm256_movemask_epi8(_mm256_packs_epi16(good, good)) as u32;
        for (half, m) in [
            (_mm256_castsi256_si128(f), bits & 0xff),
            (_mm256_extracti128_si256::<1>(f), (bits >> 16) & 0xff),
        ] {
            let pattern = _mm_loadu_si128(COMPACTION[m as usize].as_ptr().cast());
            // SAFETY: `filled + 8 <= N` here, since `filled` started this
            // iteration at most `N - 16` and the first half added at most 8;
            // the store writes eight lanes from `filled`, unaligned.
            unsafe {
                _mm_storeu_si128(
                    out.as_mut_ptr().add(filled).cast(),
                    _mm_shuffle_epi8(half, pattern),
                )
            };
            filled += m.count_ones() as usize;
        }
        pos += 24;
    }
    crate::sample::rej_uniform_scalar(out, filled, &buf[pos..])
}

/// Sixteen twelve-bit fields from 24 bytes, at `pos`.
///
/// # Safety
///
/// The CPU must support AVX2, and `pos + 24 <= bytes.len()`.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn twelve_bit_fields(bytes: &[u8], pos: usize) -> __m256i {
    debug_assert!(pos + 24 <= bytes.len());
    // SAFETY: the caller keeps `pos + 24` within `bytes`, so both
    // sixteen-byte loads, at `pos` and `pos + 8`, are in bounds.
    let (lo, hi) = unsafe {
        (
            _mm_loadu_si128(bytes.as_ptr().add(pos).cast()),
            _mm_loadu_si128(bytes.as_ptr().add(pos + 8).cast()),
        )
    };
    let f = _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(lo), hi);
    let f = _mm256_shuffle_epi8(f, _mm256_loadu_si256(SPREAD.as_ptr().cast()));
    // Even words take their low twelve bits; odd words the twelve above the
    // low four.
    let f = _mm256_blend_epi16::<0xaa>(f, _mm256_srli_epi16::<4>(f));
    _mm256_and_si256(f, _mm256_set1_epi16(0x0fff))
}

/// Whether every twelve-bit field of `bytes` is below `q`, for the
/// encapsulation key's modulus check. `bytes.len()` must be a multiple of 24;
/// otherwise this answers `false`.
///
/// The key is public, so the single branch at the end, on the answer, reveals
/// nothing; the loop itself does not stop early.
///
/// # Safety
///
/// The CPU must support AVX2.
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn all_below_q_12(bytes: &[u8]) -> bool {
    if !bytes.len().is_multiple_of(24) {
        return false;
    }
    let limit = _mm256_set1_epi16(Q - 1);
    let mut over = _mm256_setzero_si256();
    for pos in (0..bytes.len()).step_by(24) {
        let f = twelve_bit_fields(bytes, pos);
        over = _mm256_or_si256(over, _mm256_cmpgt_epi16(f, limit));
    }
    _mm256_testz_si256(over, over) == 1
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::avx2_oracle as oracle;
    use crate::poly::Poly;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        /// A value in `[lo, hi]`.
        fn within(&mut self, lo: i32, hi: i32) -> i16 {
            (lo + (self.next() % (hi - lo + 1) as u64) as i32) as i16
        }
    }

    /// Polynomials at the edges of `[lo, hi]` and inside it: every
    /// coefficient `hi`, every one `lo`, alternating, zero, one in from
    /// each edge, the edges and zero at random, and random values; then,
    /// past every bound, values anywhere in `i16`, after the first
    /// `in_bounds` entries.
    fn inputs(rng: &mut Rng, lo: i32, hi: i32, random: usize, wide: usize) -> Vec<[i16; N]> {
        let (l, h) = (lo as i16, hi as i16);
        let mut out = vec![
            [h; N],
            [l; N],
            core::array::from_fn(|i| if i % 2 == 0 { h } else { l }),
            [0.clamp(l, h); N],
            [h - 1; N],
            [l + 1; N],
        ];
        out.push(core::array::from_fn(|_| {
            [l, h, 0.clamp(l, h), l + 1, h - 1][(rng.next() % 5) as usize]
        }));
        for _ in 0..random {
            out.push(core::array::from_fn(|_| rng.within(lo, hi)));
        }
        for _ in 0..wide {
            out.push(core::array::from_fn(|_| rng.next() as i16));
        }
        out
    }

    const Q32: i32 = Q as i32;

    /// The generated kernels against the intrinsics they replaced and the
    /// portable code, every coefficient equal, three ways, at and inside
    /// each kernel's input bounds (`scripts/gen_mlkem_avx2.py` proves the
    /// kernels for these): the transform's input at most `q` in magnitude,
    /// the inverse's below `2^14`, base multiplication's operands at most `q`
    /// with accumulators at most `8q`, additions' operands below `2^14`.
    /// Then past every bound, values anywhere in `i16`, against the
    /// intrinsics, which wrap as the assembly does (the portable code panics
    /// in a debug build when a sum overflows).
    #[test]
    fn the_assembly_matches_the_intrinsics_and_the_portable_code() {
        if !crate::poly::avx2() {
            println!("no AVX2 on this CPU; the kernels were not exercised");
            return;
        }
        let mut rng = Rng(0x6d6c_6b65_6d61_7632);
        let mut checked = 0;
        let bounds = [(-Q32, Q32), (-16384, 16383), (-1665, 1665)];
        for (which, &(lo, hi)) in bounds.iter().enumerate() {
            for (n, c) in inputs(&mut rng, lo, hi, 150, 40).into_iter().enumerate() {
                let wide = n >= 157;
                let (mut asm, mut old, mut slow) = (c, c, Poly { c });
                // SAFETY: the CPU has AVX2, tested above, as for every call
                // below.
                unsafe {
                    ntt(&mut asm);
                    oracle::ntt(&mut old);
                }
                assert_eq!(asm, old, "ntt, bound {which}, input {n}");
                if !wide && which != 1 {
                    slow.ntt_portable();
                    assert_eq!(asm, slow.c, "ntt, bound {which}, input {n}");
                }
                let (mut asm, mut old, mut slow) = (c, c, Poly { c });
                // SAFETY: as above.
                unsafe {
                    inv_ntt(&mut asm);
                    oracle::inv_ntt(&mut old);
                }
                assert_eq!(asm, old, "inv_ntt, bound {which}, input {n}");
                if !wide {
                    slow.inv_ntt_portable();
                    assert_eq!(asm, slow.c, "inv_ntt, bound {which}, input {n}");
                }
                let other = inputs(&mut rng, lo, hi, 1, 0)[n % 8];
                let (mut asm, mut old, mut slow) = (c, c, Poly { c });
                // SAFETY: as above.
                unsafe {
                    add_assign(&mut asm, &other);
                    oracle::add_assign(&mut old, &other);
                }
                assert_eq!(asm, old, "add_assign, bound {which}, input {n}");
                if !wide {
                    slow.add_assign_portable(&Poly { c: other });
                    assert_eq!(asm, slow.c, "add_assign, bound {which}, input {n}");
                }
                checked += 1;
            }
        }
        // Base multiplication: operands at the edges of and inside `q`,
        // accumulated four times from accumulators at and inside `q`, so that
        // the fourth call's accumulator is past `3q`; then a single call on
        // accumulators at `8q`.
        let a = inputs(&mut rng, -Q32, Q32, 100, 25);
        let b = inputs(&mut rng, -Q32, Q32, 100, 25);
        let acc = inputs(&mut rng, -Q32, Q32, 100, 25);
        let acc8 = inputs(&mut rng, -8 * Q32, 8 * Q32, 100, 25);
        for (n, ((x, y), (z, z8))) in a
            .iter()
            .zip(b.iter().rev())
            .zip(acc.iter().zip(acc8.iter()))
            .enumerate()
        {
            let wide = n >= 107;
            let (mut asm, mut old, mut slow) = (*z, *z, Poly { c: *z });
            for _ in 0..4 {
                // SAFETY: as above.
                unsafe {
                    basemul_add(&mut asm, x, y);
                    oracle::basemul_add(&mut old, x, y);
                }
                if !wide {
                    slow.basemul_add_portable(&Poly { c: *x }, &Poly { c: *y });
                }
            }
            assert_eq!(asm, old, "basemul_add, input {n}");
            if !wide {
                assert_eq!(asm, slow.c, "basemul_add, input {n}");
            }
            let (mut asm, mut old, mut slow) = (*z8, *z8, Poly { c: *z8 });
            // SAFETY: as above.
            unsafe {
                basemul_add(&mut asm, x, y);
                oracle::basemul_add(&mut old, x, y);
            }
            assert_eq!(asm, old, "basemul_add at 8q, input {n}");
            if !wide {
                slow.basemul_add_portable(&Poly { c: *x }, &Poly { c: *y });
                assert_eq!(asm, slow.c, "basemul_add at 8q, input {n}");
            }
            checked += 1;
        }
        assert_eq!(checked, 3 * 197 + 132, "the comparison did not run");
    }

    /// The reductions and the conversion at every 16-bit value, the Barrett
    /// quotient's every boundary among them (and `i16::MAX`, where `t q`
    /// wraps); and compression at every `x` in `[0, q)`, each width, so at
    /// every rounding boundary, and past it against the intrinsics.
    #[test]
    fn the_assembly_matches_at_every_value() {
        if !crate::poly::avx2() {
            return;
        }
        for chunk in 0..256 {
            let c: [i16; N] = core::array::from_fn(|i| (chunk * 256 + i) as u16 as i16);
            type Kernel = unsafe fn(&mut [i16; N]);
            type Named = (&'static str, Kernel, Kernel, fn(&mut Poly));
            let kernels: [Named; 3] = [
                ("reduce", reduce, oracle::reduce, Poly::reduce_portable),
                (
                    "normalize",
                    normalize,
                    oracle::normalize,
                    Poly::normalize_portable,
                ),
                (
                    "to_mont",
                    to_mont,
                    oracle::to_mont,
                    Poly::montgomery_form_portable,
                ),
            ];
            for (name, asm_fn, old_fn, slow_fn) in kernels {
                let (mut asm, mut old, mut slow) = (c, c, Poly { c });
                // SAFETY: the CPU has AVX2, tested above.
                unsafe {
                    asm_fn(&mut asm);
                    old_fn(&mut old);
                }
                slow_fn(&mut slow);
                assert_eq!(asm, old, "{name}, chunk {chunk}");
                assert_eq!(asm, slow.c, "{name}, chunk {chunk}");
            }
        }
        let mut rng = Rng(0x636f_6d70_7265_7373);
        for d in 1..=12u32 {
            for base in (0..Q).step_by(N) {
                let c: [i16; N] = core::array::from_fn(|i| (base + i as i16).min(Q - 1));
                let (mut asm, mut old) = ([0; N], [0; N]);
                // SAFETY: as above.
                unsafe {
                    compress(&c, d, &mut asm);
                    oracle::compress(&c, d, &mut old);
                }
                let slow: [i16; N] =
                    core::array::from_fn(|i| crate::encode::compress(c[i], d) as i16);
                assert_eq!(asm, old, "compress at d={d} from {base}");
                assert_eq!(asm, slow, "compress at d={d} from {base}");
            }
            if [1, 4, 5, 10, 11].contains(&d) {
                for n in 0..8 {
                    let c: [i16; N] = core::array::from_fn(|_| rng.next() as i16);
                    let (mut asm, mut old) = ([0; N], [0; N]);
                    // SAFETY: as above.
                    unsafe {
                        compress(&c, d, &mut asm);
                        oracle::compress(&c, d, &mut old);
                    }
                    assert_eq!(asm, old, "compress at d={d}, wide input {n}");
                }
            }
        }
    }

    /// Twelve-bit decoding at every field value in every position, and on
    /// random bytes; `cbd2` on bytes all zero, all one, alternating and
    /// random: three ways, the portable side from `unpack8` and `reduce_12`,
    /// and from `sample::cbd2`, the functions the portable paths run.
    #[test]
    fn the_assembly_decodes_and_samples_as_the_portable_code() {
        if !crate::poly::avx2() {
            return;
        }
        let mut rng = Rng(0x6465_636f_6465_3132);
        let mut cases: Vec<[u8; 384]> = Vec::new();
        for base in (0u16..4096).step_by(N) {
            let p = Poly {
                c: core::array::from_fn(|i| ((base as usize + i * 17) % 4096) as i16),
            };
            let mut packed = [0u8; 384];
            crate::encode::byte_encode(&p, 12, &mut packed);
            cases.push(packed);
        }
        cases.push([0xff; 384]);
        for _ in 0..32 {
            cases.push(core::array::from_fn(|_| rng.next() as u8));
        }
        for (n, bytes) in cases.iter().enumerate() {
            let (mut asm, mut old) = ([0; N], [0; N]);
            // SAFETY: the CPU has AVX2, tested above.
            unsafe {
                decode12(bytes, &mut asm);
                oracle::decode12(bytes, &mut old);
            }
            let mut slow = [0i16; N];
            for (g, chunk) in bytes.chunks_exact(12).enumerate() {
                let mut buf = [0u8; 16];
                buf[..12].copy_from_slice(chunk);
                for (k, v) in crate::encode::unpack8::<12>(&buf).iter().enumerate() {
                    slow[8 * g + k] = crate::encode::reduce_12(*v);
                }
            }
            assert_eq!(asm, old, "decode12, case {n}");
            assert_eq!(asm, slow, "decode12, case {n}");
        }
        let mut cases: Vec<[u8; 128]> =
            vec![[0; 128], [0xff; 128], [0x55; 128], [0xaa; 128], [0x0f; 128]];
        for _ in 0..64 {
            cases.push(core::array::from_fn(|_| rng.next() as u8));
        }
        for (n, bytes) in cases.iter().enumerate() {
            let (mut asm, mut old) = ([0; N], [0; N]);
            // SAFETY: as above.
            unsafe {
                cbd2(bytes, &mut asm);
                oracle::cbd2(bytes, &mut old);
            }
            let mut slow = [0i16; N];
            for (i, w) in bytes.chunks_exact(4).enumerate() {
                let w = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
                slow[8 * i..8 * i + 8].copy_from_slice(&crate::sample::cbd2(w));
            }
            assert_eq!(asm, old, "cbd2, case {n}");
            assert_eq!(asm, slow, "cbd2, case {n}");
        }
    }

    /// The whole multiplication through the kernels against schoolbook
    /// multiplication: the check that the transform is the right one, not
    /// only the same as another.
    #[test]
    fn the_assembly_multiplies_correctly() {
        if !crate::poly::avx2() {
            return;
        }
        let mut rng = Rng(0x0204_0608_0a0c_0e10);
        for round in 0..4 {
            let a: [i16; N] = core::array::from_fn(|_| (rng.next() % Q as u64) as i16);
            let b: [i16; N] = core::array::from_fn(|_| (rng.next() % Q as u64) as i16);
            let mut want = [0i64; N];
            for i in 0..N {
                for j in 0..N {
                    let p = a[i] as i64 * b[j] as i64;
                    if i + j < N {
                        want[i + j] += p;
                    } else {
                        want[i + j - N] -= p;
                    }
                }
            }
            let (mut fa, mut fb, mut got) = (a, b, [0; N]);
            // SAFETY: the CPU has AVX2, tested above.
            unsafe {
                ntt(&mut fa);
                ntt(&mut fb);
                basemul_add(&mut got, &fa, &fb);
                reduce(&mut got);
                inv_ntt(&mut got);
            }
            for (g, w) in got.iter().zip(want.iter()) {
                assert_eq!(
                    (*g as i64).rem_euclid(Q as i64),
                    w.rem_euclid(Q as i64),
                    "round {round}"
                );
            }
        }
    }
}
