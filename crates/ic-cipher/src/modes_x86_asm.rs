//! The modes other than GCM on 512-bit VAES (and POLYVAL on 512-bit
//! VPCLMULQDQ), as inline assembly.
//!
//! [`crate::aes`] chooses these for whole 512-byte groups (256 for POLYVAL)
//! when the CPU has AVX-512F, AVX-512BW, VAES and VPCLMULQDQ (a
//! [`crate::gcm_x86::Wide512`] token), and runs everything else -- the
//! remainder, the partial block, XTS's ciphertext stealing -- on the AES-NI
//! kernels in `aes::x86`, which are the reference these are tested against.
//!
//! # Shape
//!
//! Each kernel is one `asm!` block, in a `*_body` function that is always
//! inlined into a wrapper that never is: `*_groups`, which the library calls
//! and the all-`groups` probes call, and, with the `ct-probes` feature,
//! `*_groups_g1`, the same block with the group count the constant 1, so the
//! compiled loop has a fixed trip count for a proof that has no loop
//! invariant yet. The block is in the form of `gcm_x86_asm::zmm_groups`: it
//! names `zmm0`..`zmm15` itself and
//! declares all sixteen clobbered (naming a `zmm` register as an operand needs
//! the `avx512f` target feature, which Rust 1.87 does not have), touches no
//! stack, and ends with `vzeroall`, which clears the round keys, keystream,
//! tweaks and hash state from every register it used. `zmm16`..`zmm31` and
//! the mask registers are not used. Every instruction is in the integer
//! domain (`vmovdqu64`, `vpxorq`, `vpternlogq`, never a float-domain move or
//! logical).
//!
//! The loop over groups is in the assembly, a `dec`/`jnz` on a count of
//! groups the caller computes from the length; the body is straight-line.
//! Measured with the loop moved out to Rust (one call per group), XTS and
//! CTR lost more than the five percent that would have bought, at 16 KiB and
//! at 1 MiB: each call reloads its constants, its counter or tweak state, and
//! on Windows saves and restores the ten callee-saved vector registers.
//!
//! # Width
//!
//! Thirty-two blocks a group, in eight registers: on Zen 5 `VAESENC` issues
//! twice a cycle with four cycles of latency, so eight independent chains
//! are what keep it busy, as `gcm_x86_asm`'s thirty-two-block loop found.
//! The round key is broadcast into `zmm8` before each round.
//!
//! # Key sizes
//!
//! The round count is a const parameter; AES-192's and AES-256's extra
//! rounds are assembled in or out with `.if`, so no block branches on
//! anything but its loop's back edge. Lengths, counters and the key size are
//! public. Nothing here branches on, or indexes memory by, a key, a tweak, a
//! hash key or the data.

use core::arch::asm;

/// Masks and constants, one 128-bit lane per block.
///
/// - 0: the byte reversal, per lane.
/// - 64: lane `k` holds `k` in its low byte: the counter offsets, as a
///   64-bit lane add (CTR's low half) or a 32-bit one (AES-GCM-SIV's
///   counter word), the same bytes either way.
/// - 128: `4` in each lane's low byte: the counter step between registers.
/// - 192: XTS's per-lane left shifts, `k` in both 64-bit halves of lane `k`.
/// - 256: the matching right shifts, `64 - k` (64 shifts to zero).
/// - 320: XTS's reduction, `0x87` in each lane's low 64 bits.
/// - 384: POLYVAL's reduction constant, `x^-1` byte-reversed, as
///   `gcm_x86_asm` holds it.
#[repr(C, align(64))]
struct ModeConsts([u8; 400]);

static MODE_CONSTS: ModeConsts = ModeConsts({
    let mut c = [0u8; 400];
    let mut lane = 0;
    while lane < 4 {
        let mut i = 0;
        while i < 16 {
            c[lane * 16 + i] = (15 - i) as u8;
            i += 1;
        }
        c[64 + lane * 16] = lane as u8;
        c[128 + lane * 16] = 4;
        c[192 + lane * 16] = lane as u8;
        c[192 + lane * 16 + 8] = lane as u8;
        c[256 + lane * 16] = (64 - lane) as u8;
        c[256 + lane * 16 + 8] = (64 - lane) as u8;
        c[320 + lane * 16] = 0x87;
        lane += 1;
    }
    c[384] = 1;
    c[384 + 15] = 0xc2;
    c
});

/// One AES round, `$insn`, with the round key at `{rk} + $off` broadcast into
/// `zmm8`, on the eight states `zmm0..zmm7`.
macro_rules! m_round {
    ($insn:literal, $off:literal) => {
        concat!(
            "vbroadcasti32x4 zmm8, xmmword ptr [{rk} + ",
            $off,
            "]\n",
            $insn,
            " zmm0, zmm0, zmm8\n",
            $insn,
            " zmm1, zmm1, zmm8\n",
            $insn,
            " zmm2, zmm2, zmm8\n",
            $insn,
            " zmm3, zmm3, zmm8\n",
            $insn,
            " zmm4, zmm4, zmm8\n",
            $insn,
            " zmm5, zmm5, zmm8\n",
            $insn,
            " zmm6, zmm6, zmm8\n",
            $insn,
            " zmm7, zmm7, zmm8\n",
        )
    };
}

/// Round key 0 XORed into the eight states.
macro_rules! m_whiten {
    () => {
        concat!(
            "vbroadcasti32x4 zmm8, xmmword ptr [{rk}]\n",
            "vpxorq zmm0, zmm0, zmm8\n",
            "vpxorq zmm1, zmm1, zmm8\n",
            "vpxorq zmm2, zmm2, zmm8\n",
            "vpxorq zmm3, zmm3, zmm8\n",
            "vpxorq zmm4, zmm4, zmm8\n",
            "vpxorq zmm5, zmm5, zmm8\n",
            "vpxorq zmm6, zmm6, zmm8\n",
            "vpxorq zmm7, zmm7, zmm8\n",
        )
    };
}

/// Rounds 1 to the last, `$e` the round instruction and `$l` the last
/// round's. `{r}` is the round count, a constant: the `.if`s choose
/// instructions at assembly time.
macro_rules! m_rounds {
    ($e:literal, $l:literal) => {
        concat!(
            m_round!($e, "16"),
            m_round!($e, "32"),
            m_round!($e, "48"),
            m_round!($e, "64"),
            m_round!($e, "80"),
            m_round!($e, "96"),
            m_round!($e, "112"),
            m_round!($e, "128"),
            m_round!($e, "144"),
            ".if {r} > 10\n",
            m_round!($e, "160"),
            m_round!($e, "176"),
            ".endif\n",
            ".if {r} > 12\n",
            m_round!($e, "192"),
            m_round!($e, "208"),
            ".endif\n",
            m_round!($l, "{last}"),
        )
    };
}

/// XOR the eight states with the 512 bytes at `{p}` and store them there.
macro_rules! m_xor_store {
    () => {
        concat!(
            "vpxorq zmm0, zmm0, zmmword ptr [{p}]\n",
            "vpxorq zmm1, zmm1, zmmword ptr [{p} + 64]\n",
            "vpxorq zmm2, zmm2, zmmword ptr [{p} + 128]\n",
            "vpxorq zmm3, zmm3, zmmword ptr [{p} + 192]\n",
            "vpxorq zmm4, zmm4, zmmword ptr [{p} + 256]\n",
            "vpxorq zmm5, zmm5, zmmword ptr [{p} + 320]\n",
            "vpxorq zmm6, zmm6, zmmword ptr [{p} + 384]\n",
            "vpxorq zmm7, zmm7, zmmword ptr [{p} + 448]\n",
            "vmovdqu64 zmmword ptr [{p}], zmm0\n",
            "vmovdqu64 zmmword ptr [{p} + 64], zmm1\n",
            "vmovdqu64 zmmword ptr [{p} + 128], zmm2\n",
            "vmovdqu64 zmmword ptr [{p} + 192], zmm3\n",
            "vmovdqu64 zmmword ptr [{p} + 256], zmm4\n",
            "vmovdqu64 zmmword ptr [{p} + 320], zmm5\n",
            "vmovdqu64 zmmword ptr [{p} + 384], zmm6\n",
            "vmovdqu64 zmmword ptr [{p} + 448], zmm7\n",
        )
    };
}

// ---------------------------------------------------------------------------
// Counter mode.
//
// `zmm9` holds four consecutive counters, one a lane, in the form the lane
// add works on; `zmm10` the step of four, `zmm11` the byte reversal (big-
// endian counters only). SP 800-38A's counter is the whole block, big-endian:
// reversed, its low 64 bits are each lane's low qword, and `vpaddq` steps
// them. The caller splits calls so that no carry leaves the low 64 bits
// inside one, and takes a group that would carry on the AES-NI path. AES-GCM-
// SIV's counter is the block's first 32 bits, little-endian, wrapping on its
// own: `vpaddd` on the block as it is.

/// The counter blocks of one group into `zmm0..zmm7`, from `zmm9`.
macro_rules! m_ctr_blocks {
    (be) => {
        concat!(
            "vpshufb zmm0, zmm9, zmm11\n",
            "vpaddq zmm9, zmm9, zmm10\n",
            "vpshufb zmm1, zmm9, zmm11\n",
            "vpaddq zmm9, zmm9, zmm10\n",
            "vpshufb zmm2, zmm9, zmm11\n",
            "vpaddq zmm9, zmm9, zmm10\n",
            "vpshufb zmm3, zmm9, zmm11\n",
            "vpaddq zmm9, zmm9, zmm10\n",
            "vpshufb zmm4, zmm9, zmm11\n",
            "vpaddq zmm9, zmm9, zmm10\n",
            "vpshufb zmm5, zmm9, zmm11\n",
            "vpaddq zmm9, zmm9, zmm10\n",
            "vpshufb zmm6, zmm9, zmm11\n",
            "vpaddq zmm9, zmm9, zmm10\n",
            "vpshufb zmm7, zmm9, zmm11\n",
            "vpaddq zmm9, zmm9, zmm10\n",
        )
    };
    (le32) => {
        concat!(
            "vmovdqa64 zmm0, zmm9\n",
            "vpaddd zmm9, zmm9, zmm10\n",
            "vmovdqa64 zmm1, zmm9\n",
            "vpaddd zmm9, zmm9, zmm10\n",
            "vmovdqa64 zmm2, zmm9\n",
            "vpaddd zmm9, zmm9, zmm10\n",
            "vmovdqa64 zmm3, zmm9\n",
            "vpaddd zmm9, zmm9, zmm10\n",
            "vmovdqa64 zmm4, zmm9\n",
            "vpaddd zmm9, zmm9, zmm10\n",
            "vmovdqa64 zmm5, zmm9\n",
            "vpaddd zmm9, zmm9, zmm10\n",
            "vmovdqa64 zmm6, zmm9\n",
            "vpaddd zmm9, zmm9, zmm10\n",
            "vmovdqa64 zmm7, zmm9\n",
            "vpaddd zmm9, zmm9, zmm10\n",
        )
    };
}

macro_rules! m_ctr_kernel {
    ($kind:tt, $setup:literal, $p:ident, $n:ident, $ctr:ident, $rk:ident) => {
        asm!(
            "vbroadcasti32x4 zmm9, xmmword ptr [{ctr}]",
            $setup,
            "vmovdqu64 zmm10, zmmword ptr [{c} + 128]",
            "2:",
            m_ctr_blocks!($kind),
            m_whiten!(),
            m_rounds!("vaesenc", "vaesenclast"),
            m_xor_store!(),
            "add {p}, 512",
            "dec {n}",
            "jnz 2b",
            "vzeroall",
            p = inout(reg) $p => _,
            n = inout(reg) $n => _,
            ctr = in(reg) $ctr,
            rk = in(reg) $rk,
            c = in(reg) MODE_CONSTS.0.as_ptr(),
            r = const R,
            last = const R * 16,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
            options(nostack),
        )
    };
}

/// CTR over `groups` groups of 512 bytes at `p`, in place, from the counter
/// block at `ctr`: SP 800-38A's whole-block big-endian counter, or with
/// `LE32` AES-GCM-SIV's. The counter is read, not advanced; the caller
/// advances its own copy by `32 * groups`.
///
/// # Safety
///
/// - The CPU must have AVX-512F, AVX-512BW and VAES: a
///   [`crate::gcm_x86::Wide512`] token's guarantee.
/// - `p` must point to `groups * 512` readable and writable bytes, and
///   `groups` must be at least one.
/// - `ctr` must point to 16 readable bytes; big-endian, its low 64 bits must
///   not carry within the `32 * groups` blocks.
/// - `rk` must point to the `R + 1` encryption round keys of an AES-NI
///   schedule, `R` being 10, 12 or 14.
#[inline(always)]
unsafe fn ctr_groups_body<const R: usize, const LE32: bool>(
    p: *mut u8,
    groups: usize,
    ctr: *const u8,
    rk: *const u8,
) {
    debug_assert!(groups > 0);
    // SAFETY: the caller upholds the contract above, which covers every
    // memory access the block makes besides the static constants. The block
    // uses `zmm0`..`zmm15` only, declares all sixteen clobbered, touches no
    // stack, and ends with `vzeroall`; see the module documentation.
    unsafe {
        if LE32 {
            m_ctr_kernel!(
                le32,
                "vpaddd zmm9, zmm9, zmmword ptr [{c} + 64]",
                p,
                groups,
                ctr,
                rk
            );
        } else {
            m_ctr_kernel!(
                be,
                "vmovdqu64 zmm11, zmmword ptr [{c}]\nvpshufb zmm9, zmm9, zmm11\nvpaddq zmm9, zmm9, zmmword ptr [{c} + 64]",
                p,
                groups,
                ctr,
                rk
            );
        }
    }
}

/// The kernel above, never inlined: the one the library calls, and the
/// probes' all-`groups` form. The contract is `ctr_groups_body`'s.
///
/// # Safety
///
/// As for `ctr_groups_body`.
#[inline(never)]
pub(crate) unsafe fn ctr_groups<const R: usize, const LE32: bool>(
    p: *mut u8,
    groups: usize,
    ctr: *const u8,
    rk: *const u8,
) {
    // SAFETY: the caller upholds the same contract.
    unsafe { ctr_groups_body::<R, LE32>(p, groups, ctr, rk) }
}

/// The same kernel with `groups` the constant 1, for the compiled-code
/// probes: a fixed trip count, for a proof that has no loop invariant yet.
///
/// # Safety
///
/// As for `ctr_groups_body`, with one group.
#[cfg(feature = "ct-probes")]
#[inline(never)]
pub(crate) unsafe fn ctr_groups_g1<const R: usize, const LE32: bool>(
    p: *mut u8,
    ctr: *const u8,
    rk: *const u8,
) {
    // SAFETY: the caller upholds the same contract for one group.
    unsafe { ctr_groups_body::<R, LE32>(p, 1, ctr, rk) }
}

// ---------------------------------------------------------------------------
// XTS.
//
// The tweak is one little-endian 128-bit integer per block, multiplied by
// alpha (`x`) from block to block. Four consecutive tweaks sit one a lane;
// register `i` of a group holds the group's first four times `x^(4i)`:
//
//     lo' = (lo << k) ^ clmul(hi >> (64 - k), 0x87)
//     hi' = (hi << k) ^ (lo >> (64 - k))
//
// shifts within each 64-bit half, a byte shift to carry the low half's top
// bits into the high half, and a carry-less multiply to fold the high half's
// into the low one: no branch, no table. It holds for `k` up to 56, the
// fold's product then fitting 64 bits. Each register's tweaks come from the
// group's first by one such product, so the eight are independent; chained,
// each from the one before, XTS ran at 40% of CTR's speed. The first
// register's lanes are the tweak times `x^0..x^3`, the same formula with a
// per-lane shift count, and the next group's are this one's times `x^32`.
//
// Registers: `zmm0..zmm7` the states, `zmm8` the round key, `zmm9` the
// group's first tweaks, `zmm10` the tweaks being made, `zmm11..zmm12`
// temporaries, `zmm15` the `0x87` constant. The eight registers of tweaks
// are kept in the caller's 512-byte `scratch` between the XOR before the
// rounds and the one after, there being no registers left; each is stored
// and reloaded at full width, so the reload is forwarded.

/// `zmm10 = zmm9 * x^$k` in every lane, `$k` from 1 to 32.
macro_rules! m_xts_mul {
    ($k:literal, $rk:literal) => {
        concat!(
            "vpsrlq zmm11, zmm9, ",
            $rk,
            "
",
            "vpslldq zmm12, zmm11, 8
",
            "vpsrldq zmm11, zmm11, 8
",
            "vpclmulqdq zmm11, zmm11, zmm15, 0x00
",
            "vpsllq zmm10, zmm9, ",
            $k,
            "
",
            "vpternlogq zmm10, zmm12, zmm11, 0x96
",
        )
    };
}

/// State `$i` from the data at `{p} + $off`, XORed with the tweaks in
/// `zmm10`, which are saved to `{s} + $off`.
macro_rules! m_xts_load {
    ($i:literal, $off:literal) => {
        concat!(
            "vmovdqu64 zmmword ptr [{s} + ",
            $off,
            "], zmm10
",
            "vpxorq zmm",
            $i,
            ", zmm10, zmmword ptr [{p} + ",
            $off,
            "]
",
        )
    };
}

macro_rules! m_xts_kernel {
    ($e:literal, $l:literal, $p:ident, $n:ident, $t:ident, $s:ident, $rk:ident) => {
        asm!(
            "vmovdqu64 zmm15, zmmword ptr [{c} + 320]",
            // The group's first tweaks into zmm9: T times x^k in lane k.
            "vbroadcasti32x4 zmm9, xmmword ptr [{t}]",
            "vpsrlvq zmm11, zmm9, zmmword ptr [{c} + 256]",
            "vpslldq zmm12, zmm11, 8",
            "vpsrldq zmm11, zmm11, 8",
            "vpclmulqdq zmm11, zmm11, zmm15, 0x00",
            "vpsllvq zmm9, zmm9, zmmword ptr [{c} + 192]",
            "vpternlogq zmm9, zmm12, zmm11, 0x96",
            "2:",
            // Each register's tweaks straight from zmm9, by x^(4i): eight
            // independent products, not a chain of eight.
            "vmovdqa64 zmm10, zmm9",
            m_xts_load!("0", "0"),
            m_xts_mul!("4", "60"),
            m_xts_load!("1", "64"),
            m_xts_mul!("8", "56"),
            m_xts_load!("2", "128"),
            m_xts_mul!("12", "52"),
            m_xts_load!("3", "192"),
            m_xts_mul!("16", "48"),
            m_xts_load!("4", "256"),
            m_xts_mul!("20", "44"),
            m_xts_load!("5", "320"),
            m_xts_mul!("24", "40"),
            m_xts_load!("6", "384"),
            m_xts_mul!("28", "36"),
            m_xts_load!("7", "448"),
            // The next group's: times x^32.
            m_xts_mul!("32", "32"),
            "vmovdqa64 zmm9, zmm10",
            m_whiten!(),
            m_rounds!($e, $l),
            "vpxorq zmm0, zmm0, zmmword ptr [{s}]",
            "vpxorq zmm1, zmm1, zmmword ptr [{s} + 64]",
            "vpxorq zmm2, zmm2, zmmword ptr [{s} + 128]",
            "vpxorq zmm3, zmm3, zmmword ptr [{s} + 192]",
            "vpxorq zmm4, zmm4, zmmword ptr [{s} + 256]",
            "vpxorq zmm5, zmm5, zmmword ptr [{s} + 320]",
            "vpxorq zmm6, zmm6, zmmword ptr [{s} + 384]",
            "vpxorq zmm7, zmm7, zmmword ptr [{s} + 448]",
            "vmovdqu64 zmmword ptr [{p}], zmm0",
            "vmovdqu64 zmmword ptr [{p} + 64], zmm1",
            "vmovdqu64 zmmword ptr [{p} + 128], zmm2",
            "vmovdqu64 zmmword ptr [{p} + 192], zmm3",
            "vmovdqu64 zmmword ptr [{p} + 256], zmm4",
            "vmovdqu64 zmmword ptr [{p} + 320], zmm5",
            "vmovdqu64 zmmword ptr [{p} + 384], zmm6",
            "vmovdqu64 zmmword ptr [{p} + 448], zmm7",
            "add {p}, 512",
            "dec {n}",
            "jnz 2b",
            // The tweak of the block after the last: lane 0 of zmm9.
            "vmovdqu xmmword ptr [{t}], xmm9",
            "vzeroall",
            p = inout(reg) $p => _,
            n = inout(reg) $n => _,
            t = in(reg) $t,
            s = in(reg) $s,
            rk = in(reg) $rk,
            c = in(reg) MODE_CONSTS.0.as_ptr(),
            r = const R,
            last = const R * 16,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
            options(nostack),
        )
    };
}

/// XTS over `groups` groups of 512 bytes at `p`, in place, from the
/// enciphered tweak at `tweak`, which is left as the tweak of the block after
/// the last. Encrypts, or decrypts with `DEC`.
///
/// # Safety
///
/// - The CPU must have AVX-512F, AVX-512BW, VAES and VPCLMULQDQ: a
///   [`crate::gcm_x86::Wide512`] token's guarantee.
/// - `p` must point to `groups * 512` readable and writable bytes, and
///   `groups` must be at least one; `scratch` to 512 writable bytes, which
///   are left holding tweaks (the caller wipes them).
/// - `tweak` must point to 16 readable and writable bytes.
/// - `rk` must point to the `R + 1` round keys of an AES-NI schedule, the
///   encryption keys or (with `DEC`) the equivalent inverse cipher's; `R` is
///   10, 12 or 14.
#[inline(always)]
unsafe fn xts_groups_body<const R: usize, const DEC: bool>(
    p: *mut u8,
    groups: usize,
    tweak: *mut u8,
    scratch: *mut u8,
    rk: *const u8,
) {
    debug_assert!(groups > 0);
    // SAFETY: as for `ctr_groups`: every access is to a region the contract
    // names or to the static constants; `zmm0`..`zmm15` only, all declared
    // clobbered; no stack; `vzeroall` at the end.
    unsafe {
        if DEC {
            m_xts_kernel!("vaesdec", "vaesdeclast", p, groups, tweak, scratch, rk);
        } else {
            m_xts_kernel!("vaesenc", "vaesenclast", p, groups, tweak, scratch, rk);
        }
    }
}

/// The kernel above, never inlined: the one the library calls, and the
/// probes' all-`groups` form. The contract is `xts_groups_body`'s.
///
/// # Safety
///
/// As for `xts_groups_body`.
#[inline(never)]
pub(crate) unsafe fn xts_groups<const R: usize, const DEC: bool>(
    p: *mut u8,
    groups: usize,
    tweak: *mut u8,
    scratch: *mut u8,
    rk: *const u8,
) {
    // SAFETY: the caller upholds the same contract.
    unsafe { xts_groups_body::<R, DEC>(p, groups, tweak, scratch, rk) }
}

/// The same kernel with `groups` the constant 1, for the compiled-code
/// probes: a fixed trip count, for a proof that has no loop invariant yet.
///
/// # Safety
///
/// As for `xts_groups_body`, with one group.
#[cfg(feature = "ct-probes")]
#[inline(never)]
pub(crate) unsafe fn xts_groups_g1<const R: usize, const DEC: bool>(
    p: *mut u8,
    tweak: *mut u8,
    scratch: *mut u8,
    rk: *const u8,
) {
    // SAFETY: the caller upholds the same contract for one group.
    unsafe { xts_groups_body::<R, DEC>(p, 1, tweak, scratch, rk) }
}

// ---------------------------------------------------------------------------
// CBC decryption.
//
// Plaintext block `j` is `D(C_j) ^ C_(j-1)`. With the ciphertext four blocks
// a register, register `i`'s predecessors are blocks `4i-1 .. 4i+2`: the top
// block of register `i-1` and the low three of register `i`, which
// `valignq` takes from the two by a shift of six 64-bit lanes. The outputs
// are stored from the last register down, so each ciphertext register is
// still in memory when the one above it needs it. The chaining value enters
// in `xmm14` and leaves as the group's last ciphertext block, saved in
// `xmm13` before the group is overwritten.

/// Output register `$i`: its predecessors from the ciphertext at
/// `{p} + $hi` and `{p} + $lo`, XORed in and stored.
macro_rules! m_cbc_out {
    ($i:literal, $hi:literal, $lo:literal) => {
        concat!(
            "vmovdqu64 zmm9, zmmword ptr [{p} + ",
            $hi,
            "]\n",
            "valignq zmm9, zmm9, zmmword ptr [{p} + ",
            $lo,
            "], 6\n",
            "vpxorq zmm",
            $i,
            ", zmm",
            $i,
            ", zmm9\n",
            "vmovdqu64 zmmword ptr [{p} + ",
            $hi,
            "], zmm",
            $i,
            "\n",
        )
    };
}

/// CBC-decrypt `groups` groups of 512 bytes at `p` in place, from the
/// chaining value at `chain`, which is left as the last ciphertext block.
///
/// # Safety
///
/// - The CPU must have AVX-512F, AVX-512BW and VAES: a
///   [`crate::gcm_x86::Wide512`] token's guarantee.
/// - `p` must point to `groups * 512` readable and writable bytes, and
///   `groups` must be at least one; `chain` to 16 readable and writable
///   bytes.
/// - `rk` must point to the `R + 1` round keys of an AES-NI schedule's
///   equivalent inverse cipher; `R` is 10, 12 or 14.
#[inline(always)]
unsafe fn cbc_decrypt_groups_body<const R: usize>(
    p: *mut u8,
    groups: usize,
    chain: *mut u8,
    rk: *const u8,
) {
    debug_assert!(groups > 0);
    // SAFETY: as for `ctr_groups`.
    unsafe {
        asm!(
            "vmovdqu xmm14, xmmword ptr [{ch}]",
            "2:",
            "vmovdqu64 zmm0, zmmword ptr [{p}]",
            "vmovdqu64 zmm1, zmmword ptr [{p} + 64]",
            "vmovdqu64 zmm2, zmmword ptr [{p} + 128]",
            "vmovdqu64 zmm3, zmmword ptr [{p} + 192]",
            "vmovdqu64 zmm4, zmmword ptr [{p} + 256]",
            "vmovdqu64 zmm5, zmmword ptr [{p} + 320]",
            "vmovdqu64 zmm6, zmmword ptr [{p} + 384]",
            "vmovdqu64 zmm7, zmmword ptr [{p} + 448]",
            // The next chaining value, before the group is overwritten.
            "vextracti32x4 xmm13, zmm7, 3",
            m_whiten!(),
            m_rounds!("vaesdec", "vaesdeclast"),
            m_cbc_out!("7", "448", "384"),
            m_cbc_out!("6", "384", "320"),
            m_cbc_out!("5", "320", "256"),
            m_cbc_out!("4", "256", "192"),
            m_cbc_out!("3", "192", "128"),
            m_cbc_out!("2", "128", "64"),
            m_cbc_out!("1", "64", "0"),
            // Register 0: the chaining value is its first predecessor.
            "vshufi32x4 zmm10, zmm14, zmm14, 0",
            "vmovdqu64 zmm9, zmmword ptr [{p}]",
            "valignq zmm9, zmm9, zmm10, 6",
            "vpxorq zmm0, zmm0, zmm9",
            "vmovdqu64 zmmword ptr [{p}], zmm0",
            "vmovdqa xmm14, xmm13",
            "add {p}, 512",
            "dec {n}",
            "jnz 2b",
            "vmovdqu xmmword ptr [{ch}], xmm14",
            "vzeroall",
            p = inout(reg) p => _,
            n = inout(reg) groups => _,
            ch = in(reg) chain,
            rk = in(reg) rk,
            r = const R,
            last = const R * 16,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
            options(nostack),
        );
    }
}

/// The kernel above, never inlined: the one the library calls, and the
/// probes' all-`groups` form. The contract is `cbc_decrypt_groups_body`'s.
///
/// # Safety
///
/// As for `cbc_decrypt_groups_body`.
#[inline(never)]
pub(crate) unsafe fn cbc_decrypt_groups<const R: usize>(
    p: *mut u8,
    groups: usize,
    chain: *mut u8,
    rk: *const u8,
) {
    // SAFETY: the caller upholds the same contract.
    unsafe { cbc_decrypt_groups_body::<R>(p, groups, chain, rk) }
}

/// The same kernel with `groups` the constant 1, for the compiled-code
/// probes: a fixed trip count, for a proof that has no loop invariant yet.
///
/// # Safety
///
/// As for `cbc_decrypt_groups_body`, with one group.
#[cfg(feature = "ct-probes")]
#[inline(never)]
pub(crate) unsafe fn cbc_decrypt_groups_g1<const R: usize>(
    p: *mut u8,
    chain: *mut u8,
    rk: *const u8,
) {
    // SAFETY: the caller upholds the same contract for one group.
    unsafe { cbc_decrypt_groups_body::<R>(p, 1, chain, rk) }
}

// ---------------------------------------------------------------------------
// POLYVAL.
//
// `gcm_x86_asm::zmm_ghash!`'s arithmetic on POLYVAL's byte order: RFC 8452
// Appendix A makes POLYVAL GHASH under `mulX_GHASH(ByteReverse(H))` on
// byte-reversed blocks, and the GHASH kernels byte-reverse every block they
// load, so POLYVAL's blocks are loaded as they are. Sixteen blocks a group,
// one reduction a group; the powers twisted and with their Karatsuba
// halves, as `gcm_x86::HashKey` holds GCM's. `xmm9` is the accumulator.

// AES-GCM-SIV's, which approved-only builds leave out.
#[cfg(not(ic_approved_only))]
/// Four blocks at `{p} + $off` times the four powers at `{pw} + $off`,
/// Karatsuba, added into the unreduced sums `zmm6`/`zmm7`/`zmm8`.
macro_rules! m_pv_mul_acc {
    ($off:literal) => {
        concat!(
            "vmovdqu64 zmm5, zmmword ptr [{p} + ",
            $off,
            "]\n",
            "vpshufd zmm4, zmm5, 0x4e\n",
            "vpxorq zmm4, zmm4, zmm5\n",
            "vpclmulqdq zmm14, zmm5, zmmword ptr [{pw} + ",
            $off,
            "], 0x00\n",
            "vpclmulqdq zmm15, zmm5, zmmword ptr [{pw} + ",
            $off,
            "], 0x11\n",
            "vpclmulqdq zmm4, zmm4, zmmword ptr [{pk} + ",
            $off,
            "], 0x00\n",
            "vpxorq zmm6, zmm6, zmm14\n",
            "vpxorq zmm8, zmm8, zmm15\n",
            "vpxorq zmm7, zmm7, zmm4\n",
        )
    };
}

/// POLYVAL over `groups` groups of 256 bytes at `p`, into the accumulator at
/// `acc` (POLYVAL's byte order), read on entry and written on exit.
///
/// # Safety
///
/// - The CPU must have AVX-512F, AVX-512BW and VPCLMULQDQ: a
///   [`crate::gcm_x86::Wide512`] token's guarantee.
/// - `p` must point to `groups * 256` readable bytes, and `groups` must be at
///   least one; `acc` to 16 readable and writable bytes.
/// - `pw` and `pk` must point to 256 readable bytes each: the twisted powers
///   `H^16 .. H^1` of the GHASH key, byte-reversed, and their Karatsuba
///   halves, as `polyval` makes them.
#[cfg(not(ic_approved_only))]
#[inline(always)]
unsafe fn polyval_groups_body(
    p: *const u8,
    groups: usize,
    acc: *mut u8,
    pw: *const u8,
    pk: *const u8,
) {
    debug_assert!(groups > 0);
    // SAFETY: as for `ctr_groups`; this block only reads `p`, `pw`, `pk` and
    // the constants, and reads and writes `acc`.
    unsafe {
        asm!(
            "vmovdqu xmm9, xmmword ptr [{acc}]",
            "2:",
            // Blocks 0..4 times H^16..H^13 start the sums.
            "vmovdqu64 zmm5, zmmword ptr [{p}]",
            "vpshufd zmm4, zmm5, 0x4e",
            "vpxorq zmm4, zmm4, zmm5",
            "vpclmulqdq zmm6, zmm5, zmmword ptr [{pw}], 0x00",
            "vpclmulqdq zmm8, zmm5, zmmword ptr [{pw}], 0x11",
            "vpclmulqdq zmm7, zmm4, zmmword ptr [{pk}], 0x00",
            m_pv_mul_acc!("64"),
            m_pv_mul_acc!("128"),
            m_pv_mul_acc!("192"),
            // Sum the four lanes of each of lo, mid, hi.
            "vextracti64x4 ymm14, zmm6, 1",
            "vpxor ymm6, ymm6, ymm14",
            "vextracti128 xmm14, ymm6, 1",
            "vpxor xmm6, xmm6, xmm14",
            "vextracti64x4 ymm14, zmm7, 1",
            "vpxor ymm7, ymm7, ymm14",
            "vextracti128 xmm14, ymm7, 1",
            "vpxor xmm7, xmm7, xmm14",
            "vextracti64x4 ymm14, zmm8, 1",
            "vpxor ymm8, ymm8, ymm14",
            "vextracti128 xmm14, ymm8, 1",
            "vpxor xmm8, xmm8, xmm14",
            // Y*H^16, Karatsuba too, added in: (Y ^ X0)*H^16 = Y*H^16 ^ X0*H^16.
            "vpshufd xmm4, xmm9, 0x4e",
            "vpxor xmm4, xmm4, xmm9",
            "vpclmulqdq xmm14, xmm9, xmmword ptr [{pw}], 0x00",
            "vpclmulqdq xmm15, xmm9, xmmword ptr [{pw}], 0x11",
            "vpclmulqdq xmm4, xmm4, xmmword ptr [{pk}], 0x00",
            "vpxor xmm6, xmm6, xmm14",
            "vpxor xmm8, xmm8, xmm15",
            "vpxor xmm7, xmm7, xmm4",
            // The middle term, then the two folds by x^-1's high half.
            "vpxor xmm7, xmm7, xmm6",
            "vpxor xmm7, xmm7, xmm8",
            "vpslldq xmm14, xmm7, 8",
            "vpxor xmm6, xmm6, xmm14",
            "vpsrldq xmm14, xmm7, 8",
            "vpxor xmm8, xmm8, xmm14",
            "vpclmulqdq xmm14, xmm6, xmmword ptr [{c} + 384], 0x10",
            "vpshufd xmm6, xmm6, 0x4e",
            "vpxor xmm6, xmm6, xmm14",
            "vpclmulqdq xmm14, xmm6, xmmword ptr [{c} + 384], 0x10",
            "vpshufd xmm6, xmm6, 0x4e",
            "vpxor xmm6, xmm6, xmm8",
            "vpxor xmm9, xmm6, xmm14",
            "add {p}, 256",
            "dec {n}",
            "jnz 2b",
            "vmovdqu xmmword ptr [{acc}], xmm9",
            "vzeroall",
            p = inout(reg) p => _,
            n = inout(reg) groups => _,
            acc = in(reg) acc,
            pw = in(reg) pw,
            pk = in(reg) pk,
            c = in(reg) MODE_CONSTS.0.as_ptr(),
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
            options(nostack),
        );
    }
}

/// The kernel above, never inlined: the one the library calls, and the
/// probes' all-`groups` form. The contract is `polyval_groups_body`'s.
///
/// # Safety
///
/// As for `polyval_groups_body`.
#[cfg(not(ic_approved_only))]
#[inline(never)]
pub(crate) unsafe fn polyval_groups(
    p: *const u8,
    groups: usize,
    acc: *mut u8,
    pw: *const u8,
    pk: *const u8,
) {
    // SAFETY: the caller upholds the same contract.
    unsafe { polyval_groups_body(p, groups, acc, pw, pk) }
}

/// The same kernel with `groups` the constant 1, for the compiled-code
/// probes: a fixed trip count, for a proof that has no loop invariant yet.
///
/// # Safety
///
/// As for `polyval_groups_body`, with one group.
#[cfg(not(ic_approved_only))]
#[cfg(feature = "ct-probes")]
#[inline(never)]
pub(crate) unsafe fn polyval_groups_g1(p: *const u8, acc: *mut u8, pw: *const u8, pk: *const u8) {
    // SAFETY: the caller upholds the same contract for one group.
    unsafe { polyval_groups_body(p, 1, acc, pw, pk) }
}
