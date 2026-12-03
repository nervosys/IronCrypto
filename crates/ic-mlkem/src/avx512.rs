//! SampleNTT's rejection step on AVX-512: thirty-two candidates per
//! iteration, compacted with `vpcompressw`, where the AVX2 form takes sixteen
//! and compacts them eight at a time through a table.
//!
//! Matrix expansion is most of ML-KEM's Keccak, and between permutations the
//! lane scheduler spent more of its scalar time here than anywhere else:
//! about 24 ns per 168-byte SHAKE128 block on AVX2 on the Zen 5 part this was
//! measured on, against a 200 ns permutation, and some 27 blocks per
//! ML-KEM-768 matrix, all of them in series with the permutations. See
//! [`rej_uniform`] for the figures.
//!
//! The AVX-512 target features cannot be named at this workspace's minimum
//! Rust version, so this is assembly rather than intrinsics, and the CPU is
//! asked for the features with `is_x86_feature_detected!`, which also
//! confirms that the operating system saves the `zmm` and mask state.
//!
//! Not constant time, and it need not be: its input is SHAKE128 output from
//! the public seed `rho`, and how many candidates it accepts is already
//! visible in how many blocks the sampler squeezes (`crate::lanes`, "Constant
//! time").

use crate::poly::N;
use core::arch::asm;

/// Whether this CPU has what [`rej_uniform`] uses: AVX-512BW (byte and word
/// masked moves, `vpsrlvw`, `vpcmpuw`), AVX-512 VBMI (`vpermb`), AVX-512
/// VBMI2 (`vpcompressw`) and POPCNT. Asked once and cached. `--cfg ic_no_avx512`
/// answers no, for measuring the AVX2 path on a CPU that has more.
pub(crate) fn available() -> bool {
    use core::sync::atomic::{AtomicU8, Ordering};
    // 0 not yet asked, 1 yes, 2 no.
    static CACHED: AtomicU8 = AtomicU8::new(0);
    match CACHED.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => {
            let have = !cfg!(ic_no_avx512)
                && std::is_x86_feature_detected!("avx512f")
                && std::is_x86_feature_detected!("avx512bw")
                && std::is_x86_feature_detected!("avx512vbmi")
                && std::is_x86_feature_detected!("avx512vbmi2")
                && std::is_x86_feature_detected!("popcnt");
            CACHED.store(u8::from(!have) + 1, Ordering::Relaxed);
            have
        }
    }
}

/// The loop's constants, one 64-byte row each.
#[repr(C, align(64))]
struct Constants {
    /// `vpermb` indices: three bytes `3j, 3j+1, 3j+2` of the input become the
    /// four bytes `3j, 3j+1, 3j+1, 3j+2`, so that word `2j` holds the first
    /// twelve-bit candidate in its low bits and word `2j+1` the second in its
    /// high twelve.
    spread: [u8; 64],
    /// `vpsrlvw` counts: 0 for the even words, 4 for the odd.
    shift: [u16; 32],
    /// The twelve-bit mask, in every word.
    twelve: [u16; 32],
    /// `q`, in every word.
    q: [u16; 32],
}

static CONSTANTS: Constants = Constants {
    spread: {
        let mut s = [0u8; 64];
        let mut j = 0;
        while j < 16 {
            s[4 * j] = (3 * j) as u8;
            s[4 * j + 1] = (3 * j + 1) as u8;
            s[4 * j + 2] = (3 * j + 1) as u8;
            s[4 * j + 3] = (3 * j + 2) as u8;
            j += 1;
        }
        s
    },
    shift: {
        let mut s = [0u16; 32];
        let mut j = 1;
        while j < 32 {
            s[j] = 4;
            j += 2;
        }
        s
    },
    twelve: [0x0fff; 32],
    q: [crate::poly::Q as u16; 32],
};

/// `crate::sample::rej_uniform_scalar`, forty-eight bytes at a time: parse
/// `buf` into twelve-bit candidates in order and write each one below `q`
/// to `out[filled..]`, stopping when `filled` reaches `N`. Returns the new
/// count. A trailing partial group of fewer than three bytes is ignored, as
/// the scalar form ignores it.
///
/// The whole buffer is one loop: each pass takes forty-eight bytes, or what
/// is left of `buf` in whole groups through a narrower load mask and
/// candidate mask, and stores what it accepts through a mask that stops at
/// `N`. So unlike the AVX2 form it writes nothing at or above `N` and needs
/// no scalar tail; coefficients above the returned count may still have
/// been overwritten with rejected candidates, which the next call replaces.
///
/// On the Zen 5 part this was measured on, one 168-byte SHAKE128 block took
/// a median of 24 ns on AVX2 and 9.3 ns here (14.3 to 26.4 and 5.7 to 10.6
/// over three rounds at fill counts 0, 91 and 182, alternating, best of nine
/// runs of 20 000 calls each; the machine was shared).
///
/// # Safety
///
/// [`available`] must have returned true.
#[inline(never)]
pub(crate) unsafe fn rej_uniform(out: &mut [i16; N], mut filled: usize, buf: &[u8]) -> usize {
    // Whole forty-eight-byte passes, then one over the remaining whole
    // groups, if any: `tail` bytes holding `2 * tail / 3` candidates.
    let tail = buf.len() % 48 / 3 * 3;
    let passes = buf.len() / 48 + usize::from(tail != 0);
    if passes == 0 || filled >= N {
        return filled;
    }
    let (tail_bytes, tail_candidates) = if tail == 0 {
        (0xffff_ffff_ffffu64, 0xffff_ffffu64)
    } else {
        ((1u64 << tail) - 1, (1u64 << (tail / 3 * 2)) - 1)
    };
    // SAFETY: the caller has established the CPU features. The block reads
    // `CONSTANTS` (256 bytes, 64-byte aligned). Pass `i` of `passes` reads
    // `buf` at `48 * i` through the load mask in `k1`: 48 bytes on every
    // pass but the last, and on the last `tail_bytes`' `tail` bytes when the
    // length is not a multiple of 48, so every byte read lies inside `buf`
    // and the masked-off ones are neither read nor faulted on. Each pass
    // first stops if `filled` has reached `N`, and otherwise writes `out`
    // at `filled` through the store mask in `k4`, which keeps the lowest
    // `min(32, N - filled)` words, so no store reaches `out[N]`; `filled`
    // then grows by at most that many. It uses `zmm0`..`zmm4`, declared
    // clobbered (an `xmm` clobber covers the whole register), and the mask
    // registers `k1`..`k4`, which can be declared only when the build
    // enables AVX-512F and are declared then; otherwise the compiler cannot
    // place a value in them, and the mask registers are caller-saved in
    // both x86-64 calling conventions, so with this function never inlined
    // no caller value is live in them. It ends with `vzeroupper`, and
    // pushes nothing.
    macro_rules! run {
        ($($more:tt)*) => {
            asm!(
                "vmovdqu64 zmm1, zmmword ptr [{c}]",
                "vmovdqu64 zmm2, zmmword ptr [{c} + 64]",
                "vmovdqu64 zmm3, zmmword ptr [{c} + 128]",
                "vmovdqu64 zmm4, zmmword ptr [{c} + 192]",
                "mov {t}, 0xffffffffffff",
                "kmovq k1, {t}",
                "mov {t:e}, 0xffffffff",
                "kmovd k3, {t:e}",
                "2:",
                "cmp {passes}, 1",
                "jne 3f",
                // The last pass: the tail's masks.
                "kmovq k1, {tail_bytes}",
                "kmovd k3, {tail_candidates:e}",
                "3:",
                // `rem` = N - filled; nothing more is wanted at zero.
                "mov {rem}, {n}",
                "sub {rem}, {filled}",
                "jz 5f",
                "vmovdqu8 zmm0 {{k1}} {{z}}, zmmword ptr [{buf}]",
                "vpermb zmm0, zmm1, zmm0",
                "vpsrlvw zmm0, zmm0, zmm2",
                "vpandq zmm0, zmm0, zmm3",
                // Predicate 1: unsigned less than, among the pass's candidates.
                "vpcmpuw k2 {{k3}}, zmm0, zmm4, 1",
                "vpcompressw zmm0 {{k2}} {{z}}, zmm0",
                // Store mask: the lowest min(32, rem) words.
                "mov {t}, -1",
                "cmp {rem}, 32",
                "jae 4f",
                "mov ecx, {rem:e}",
                "mov {t:e}, 1",
                "shl {t:e}, cl",
                "dec {t:e}",
                "4:",
                "kmovd k4, {t:e}",
                "vmovdqu16 zmmword ptr [{out} + 2*{filled}] {{k4}}, zmm0",
                "kmovd {t:e}, k2",
                "popcnt {t:e}, {t:e}",
                "cmp {t}, {rem}",
                "cmova {t}, {rem}",
                "add {filled}, {t}",
                "add {buf}, 48",
                "dec {passes}",
                "jnz 2b",
                "5:",
                "vzeroupper",
                c = in(reg) &CONSTANTS as *const Constants as *const u8,
                buf = inout(reg) buf.as_ptr() => _,
                out = in(reg) out.as_mut_ptr(),
                passes = inout(reg) passes => _,
                tail_bytes = in(reg) tail_bytes,
                tail_candidates = in(reg) tail_candidates,
                n = const N,
                filled = inout(reg) filled,
                rem = out(reg) _,
                t = out(reg) _,
                out("rcx") _,
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _, out("xmm4") _,
                $($more)*
                options(nostack),
            )
        };
    }
    #[cfg(target_feature = "avx512f")]
    // SAFETY: see the comment above the macro: the CPU has the features, and
    // the block reads `CONSTANTS` and `buf` and writes `out` within bounds.
    unsafe {
        run!(out("k1") _, out("k2") _, out("k3") _, out("k4") _,)
    };
    #[cfg(not(target_feature = "avx512f"))]
    // SAFETY: as above.
    unsafe {
        run!()
    };
    filled
}
