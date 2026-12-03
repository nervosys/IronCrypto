//! The AES-NI kernels of [`super::x86`] on x86-64, as inline assembly.
//!
//! # Why assembly
//!
//! Written with intrinsics, these kernels left copies of secrets in their
//! stack frames. AES-256 has fifteen round keys, and eight blocks in flight
//! take eight more registers: more than the sixteen there are, so the
//! compiler kept copies of round keys on the stack, and of XTS's tweaks,
//! OCB's offsets and OCB's plaintext, and left them there when the frame was
//! released. With the round count a run-time value the same happened on a
//! smaller scale: round key 0 and the last were held in registers across a
//! call to `zeroize`, and spilled around it. Here each kernel reads every
//! round key from the `Keys` it was given, `movdqa xmm8, [rk + 16 * r]` or an
//! `aesenc` memory operand -- memory the caller owns and `Keys` wipes on drop
//! -- so there is no copy, and no kernel touches the stack.
//!
//! # Shape
//!
//! Each loop is one `asm!` block. `xmm0`..`xmm7` hold eight blocks, `xmm8`
//! the round key of the moment; `xmm9`..`xmm11` hold what the mode carries
//! (counter halves, the chaining value, the tweak, the offset and checksum).
//! Each block names its registers, declares exactly those clobbered, and
//! ends by zeroing every one of them with `pxor`, so nothing it computed
//! outlives it in a register either (the callers in `aes` also clear after
//! it, `ic_core::vregs`). Every instruction is legacy SSE in the integer
//! domain -- `movdqa`, `movdqu`, `pxor`, `pand`, never a float-domain move --
//! and nothing beyond SSE2 and AES-NI: these run on CPUs without AVX.
//!
//! The loops are in the assembly: over groups of eight blocks (128 bytes),
//! then, in a second block, over the single blocks left, each a `dec`/`jnz`
//! back edge on a count the caller computes from the length. A block is
//! entered only with a count of at least one, so it has no guard of its own:
//! the choice is a Rust `if` on the length, which folds away where the length
//! is a constant (the `ct_*` probes) and leaves each loop a counter loop over
//! a count set by an immediate. What a mode carries from the groups to the
//! single blocks (the chaining value, the tweak, the offset and checksum)
//! passes through the caller's memory, where it ends anyway. Counts, counters and the round count are
//! public; nothing branches on, or indexes memory by, a key, a tweak, an
//! offset or the data. OCB's `L_i` is indexed by the trailing zeros of the
//! block number, as in the intrinsics it replaces: public.
//!
//! The round count is a const parameter, `R`; AES-192's and AES-256's extra
//! rounds are assembled in or out with `.if`, as in `modes_x86_asm`.
//!
//! # Alignment
//!
//! Legacy SSE memory operands must be 16-byte aligned. The round keys are
//! `Keys`' arrays of `__m128i`, which are; data, chains, counters, tweaks,
//! offsets and the `L` table are loaded and stored with `movdqu` only.
//!
//! XTS and OCB need each block's tweak or offset twice, before the rounds
//! and after, and there are no registers left to keep eight of them. Each is
//! parked in the block's own place in the caller's buffer, after the block
//! has been loaded, and read back after the rounds, when the output
//! overwrites it: no memory but the data's own, and nothing of it left.

use core::arch::asm;

/// XTS's doubling: `0x87` folded into dword 0 from the top bit, `1` carried
/// into dword 2 from bit 63 (`super::x86::xts_double`'s constant).
#[repr(C, align(16))]
struct Mask([u8; 16]);

static XTS_MASK: Mask = Mask([0x87, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]);

/// `$m!(i, offset)` for each of the eight blocks of a group, `$x` passed on.
macro_rules! a_each {
    ($m:ident $(, $x:tt)*) => {
        concat!(
            $m!("0", "0" $(, $x)*),
            $m!("1", "16" $(, $x)*),
            $m!("2", "32" $(, $x)*),
            $m!("3", "48" $(, $x)*),
            $m!("4", "64" $(, $x)*),
            $m!("5", "80" $(, $x)*),
            $m!("6", "96" $(, $x)*),
            $m!("7", "112" $(, $x)*),
        )
    };
}

/// One round, `$insn`, with the round key at `{rk} + $off` in `xmm8`, on
/// the eight blocks.
macro_rules! a_round8 {
    ($insn:literal, $off:literal) => {
        concat!(
            "movdqa xmm8, xmmword ptr [{rk} + ",
            $off,
            "]\n",
            $insn,
            " xmm0, xmm8\n",
            $insn,
            " xmm1, xmm8\n",
            $insn,
            " xmm2, xmm8\n",
            $insn,
            " xmm3, xmm8\n",
            $insn,
            " xmm4, xmm8\n",
            $insn,
            " xmm5, xmm8\n",
            $insn,
            " xmm6, xmm8\n",
            $insn,
            " xmm7, xmm8\n",
        )
    };
}

/// Round key 0 into the eight blocks.
macro_rules! a_whiten8 {
    () => {
        concat!(
            "movdqa xmm8, xmmword ptr [{rk}]\n",
            "pxor xmm0, xmm8\n",
            "pxor xmm1, xmm8\n",
            "pxor xmm2, xmm8\n",
            "pxor xmm3, xmm8\n",
            "pxor xmm4, xmm8\n",
            "pxor xmm5, xmm8\n",
            "pxor xmm6, xmm8\n",
            "pxor xmm7, xmm8\n",
        )
    };
}

/// Rounds 1 to the last on the eight blocks; `{r}` is the round count, a
/// constant, and `{last}` its key's offset.
macro_rules! a_rounds8 {
    ($e:literal, $l:literal) => {
        concat!(
            a_round8!($e, "16"),
            a_round8!($e, "32"),
            a_round8!($e, "48"),
            a_round8!($e, "64"),
            a_round8!($e, "80"),
            a_round8!($e, "96"),
            a_round8!($e, "112"),
            a_round8!($e, "128"),
            a_round8!($e, "144"),
            ".if {r} > 10\n",
            a_round8!($e, "160"),
            a_round8!($e, "176"),
            ".endif\n",
            ".if {r} > 12\n",
            a_round8!($e, "192"),
            a_round8!($e, "208"),
            ".endif\n",
            a_round8!($l, "{last}"),
        )
    };
}

/// Rounds 1 to the last on `xmm0` alone, each key a memory operand.
macro_rules! a_rounds1 {
    ($e:literal, $l:literal) => {
        concat!(
            $e,
            " xmm0, xmmword ptr [{rk} + 16]\n",
            $e,
            " xmm0, xmmword ptr [{rk} + 32]\n",
            $e,
            " xmm0, xmmword ptr [{rk} + 48]\n",
            $e,
            " xmm0, xmmword ptr [{rk} + 64]\n",
            $e,
            " xmm0, xmmword ptr [{rk} + 80]\n",
            $e,
            " xmm0, xmmword ptr [{rk} + 96]\n",
            $e,
            " xmm0, xmmword ptr [{rk} + 112]\n",
            $e,
            " xmm0, xmmword ptr [{rk} + 128]\n",
            $e,
            " xmm0, xmmword ptr [{rk} + 144]\n",
            ".if {r} > 10\n",
            $e,
            " xmm0, xmmword ptr [{rk} + 160]\n",
            $e,
            " xmm0, xmmword ptr [{rk} + 176]\n",
            ".endif\n",
            ".if {r} > 12\n",
            $e,
            " xmm0, xmmword ptr [{rk} + 192]\n",
            $e,
            " xmm0, xmmword ptr [{rk} + 208]\n",
            ".endif\n",
            $l,
            " xmm0, xmmword ptr [{rk} + {last}]\n",
        )
    };
}

/// Block `$i` from `{p} + $off`.
macro_rules! a_load {
    ($i:literal, $off:literal) => {
        concat!("movdqu xmm", $i, ", xmmword ptr [{p} + ", $off, "]\n")
    };
}

/// Block `$i` to `{p} + $off`.
macro_rules! a_store {
    ($i:literal, $off:literal) => {
        concat!("movdqu xmmword ptr [{p} + ", $off, "], xmm", $i, "\n")
    };
}

/// Block `$i` XORed with the bytes at `{p} + $off` (through `xmm9`), and
/// stored there.
macro_rules! a_xor_store {
    ($i:literal, $off:literal) => {
        concat!(
            "movdqu xmm9, xmmword ptr [{p} + ",
            $off,
            "]\n",
            "pxor xmm",
            $i,
            ", xmm9\n",
            "movdqu xmmword ptr [{p} + ",
            $off,
            "], xmm",
            $i,
            "\n",
        )
    };
}

/// Zero the registers named, the last thing each block does.
macro_rules! a_clear {
    ($($n:literal),*) => {
        concat!($("pxor xmm", $n, ", xmm", $n, "\n",)*)
    };
}

// ---------------------------------------------------------------------------
// Blocks, one at a time or eight.

/// Encrypt (or with `DEC` decrypt, with the equivalent inverse cipher's
/// keys) `groups` groups of eight blocks at `p` in place, then `singles`
/// blocks after them.
///
/// # Safety
///
/// - The CPU must have AES-NI.
/// - `p` must point to `(8 * groups + singles) * 16` readable and writable
///   bytes.
/// - `rk` must point to the `R + 1` round keys of a [`super::x86::Keys`]
///   (the encryption keys, or with `DEC` the inverse cipher's), 16-byte
///   aligned; `R` is 10, 12 or 14.
#[inline(always)]
pub(super) unsafe fn blocks<const R: usize, const DEC: bool>(
    p: *mut u8,
    groups: usize,
    singles: usize,
    rk: *const u8,
) {
    macro_rules! kernel {
        ($e:literal, $l:literal) => {
            if groups > 0 {
                asm!(
                    "2:",
                    a_each!(a_load),
                    a_whiten8!(),
                    a_rounds8!($e, $l),
                    a_each!(a_store),
                    "add {p}, 128",
                    "dec {g}",
                    "jnz 2b",
                    a_clear!("0", "1", "2", "3", "4", "5", "6", "7", "8"),
                    p = inout(reg) p => _,
                    g = inout(reg) groups => _,
                    rk = in(reg) rk,
                    r = const R,
                    last = const R * 16,
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                    out("xmm8") _,
                    options(nostack),
                );
            }
            if singles > 0 {
                asm!(
                    "2:",
                    "movdqu xmm0, xmmword ptr [{p}]",
                    "pxor xmm0, xmmword ptr [{rk}]",
                    a_rounds1!($e, $l),
                    "movdqu xmmword ptr [{p}], xmm0",
                    "add {p}, 16",
                    "dec {s}",
                    "jnz 2b",
                    a_clear!("0"),
                    p = inout(reg) p.add(128 * groups) => _,
                    s = inout(reg) singles => _,
                    rk = in(reg) rk,
                    r = const R,
                    last = const R * 16,
                    out("xmm0") _,
                    options(nostack),
                );
            }
        };
    }
    // SAFETY: the caller upholds the contract above, which covers every
    // memory access the blocks make (`p.add` stays inside the buffer); each
    // names its registers, declares them clobbered, touches no stack and
    // zeroes them at the end.
    unsafe {
        if DEC {
            kernel!("aesdec", "aesdeclast");
        } else {
            kernel!("aesenc", "aesenclast");
        }
    }
}

/// One block at `p`, in place: [`blocks`] with nothing but a single block.
///
/// # Safety
///
/// As for [`blocks`], with `p` pointing to 16 bytes.
#[inline(always)]
pub(super) unsafe fn block<const R: usize, const DEC: bool>(p: *mut u8, rk: *const u8) {
    macro_rules! kernel {
        ($e:literal, $l:literal) => {
            asm!(
                "movdqu xmm0, xmmword ptr [{p}]",
                "pxor xmm0, xmmword ptr [{rk}]",
                a_rounds1!($e, $l),
                "movdqu xmmword ptr [{p}], xmm0",
                a_clear!("0"),
                p = in(reg) p,
                rk = in(reg) rk,
                r = const R,
                last = const R * 16,
                out("xmm0") _,
                options(nostack),
            )
        };
    }
    // SAFETY: as for `blocks`.
    unsafe {
        if DEC {
            kernel!("aesdec", "aesdeclast");
        } else {
            kernel!("aesenc", "aesenclast");
        }
    }
}

// ---------------------------------------------------------------------------
// CBC.

/// CBC-encrypt `n` blocks at `p` in place from the chaining value at
/// `chain`, which is left as the last ciphertext block; or, with `MAC`,
/// absorb them into it without storing (CBC-MAC: CMAC, CCM, S2V). One chain
/// through the cipher, so one block at a time; the whitening XOR is taken
/// off the chain, as in the intrinsics this replaces.
///
/// # Safety
///
/// - The CPU must have AES-NI.
/// - `p` must point to `16 * n` readable bytes, writable unless `MAC`;
///   `chain` to 16 readable and writable bytes.
/// - `rk` must point to the `R + 1` encryption round keys of a
///   [`super::x86::Keys`], 16-byte aligned; `R` is 10, 12 or 14.
#[inline(always)]
pub(super) unsafe fn cbc_chain<const R: usize, const MAC: bool>(
    p: *mut u8,
    n: usize,
    chain: *mut u8,
    rk: *const u8,
) {
    if n == 0 {
        return;
    }
    // SAFETY: as for `blocks`; `xmm0` is the chain, `xmm1` the next block.
    unsafe {
        asm!(
            "movdqu xmm0, xmmword ptr [{ch}]",
            "2:",
            "movdqu xmm1, xmmword ptr [{p}]",
            "pxor xmm1, xmmword ptr [{rk}]",
            "pxor xmm0, xmm1",
            a_rounds1!("aesenc", "aesenclast"),
            ".if {mac} == 0",
            "movdqu xmmword ptr [{p}], xmm0",
            ".endif",
            "add {p}, 16",
            "dec {n}",
            "jnz 2b",
            "movdqu xmmword ptr [{ch}], xmm0",
            a_clear!("0", "1"),
            p = inout(reg) p => _,
            n = inout(reg) n => _,
            ch = in(reg) chain,
            rk = in(reg) rk,
            r = const R,
            last = const R * 16,
            mac = const MAC as usize,
            out("xmm0") _, out("xmm1") _,
            options(nostack),
        );
    }
}

/// CBC-decrypt `groups` groups of eight blocks at `p` in place, then
/// `singles` blocks, from the chaining value at `chain`, which is left as the
/// last ciphertext block.
///
/// Each output needs the ciphertext block before it, which is read back from
/// the buffer: the outputs of a group are stored from the last down, so the
/// block each one reads has not yet been overwritten. `xmm11` carries the
/// chaining value, `xmm10` the group's last ciphertext block.
///
/// # Safety
///
/// - The CPU must have AES-NI.
/// - `p` must point to `(8 * groups + singles) * 16` readable and writable
///   bytes; `chain` to 16 readable and writable bytes.
/// - `rk` must point to the `R + 1` round keys of a [`super::x86::Keys`]'
///   equivalent inverse cipher, 16-byte aligned; `R` is 10, 12 or 14.
#[inline(always)]
pub(super) unsafe fn cbc_decrypt<const R: usize>(
    p: *mut u8,
    groups: usize,
    singles: usize,
    chain: *mut u8,
    rk: *const u8,
) {
    // Output block `$i` (1 to 7): its predecessor from `{p} + $prev`.
    macro_rules! a_cbc_out {
        ($i:literal, $off:literal, $prev:literal) => {
            concat!(
                "movdqu xmm9, xmmword ptr [{p} + ",
                $prev,
                "]\n",
                "pxor xmm",
                $i,
                ", xmm9\n",
                "movdqu xmmword ptr [{p} + ",
                $off,
                "], xmm",
                $i,
                "\n",
            )
        };
    }
    // SAFETY: as for `blocks`.
    unsafe {
        if groups > 0 {
            asm!(
                "movdqu xmm11, xmmword ptr [{ch}]",
                "2:",
                a_each!(a_load),
                "movdqa xmm10, xmm7",
                a_whiten8!(),
                a_rounds8!("aesdec", "aesdeclast"),
                a_cbc_out!("7", "112", "96"),
                a_cbc_out!("6", "96", "80"),
                a_cbc_out!("5", "80", "64"),
                a_cbc_out!("4", "64", "48"),
                a_cbc_out!("3", "48", "32"),
                a_cbc_out!("2", "32", "16"),
                a_cbc_out!("1", "16", "0"),
                "pxor xmm0, xmm11",
                "movdqu xmmword ptr [{p}], xmm0",
                "movdqa xmm11, xmm10",
                "add {p}, 128",
                "dec {g}",
                "jnz 2b",
                "movdqu xmmword ptr [{ch}], xmm11",
                a_clear!("0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11"),
                p = inout(reg) p => _,
                g = inout(reg) groups => _,
                ch = in(reg) chain,
                rk = in(reg) rk,
                r = const R,
                last = const R * 16,
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                options(nostack),
            );
        }
        if singles > 0 {
            asm!(
                "movdqu xmm11, xmmword ptr [{ch}]",
                "2:",
                "movdqu xmm0, xmmword ptr [{p}]",
                "movdqa xmm10, xmm0",
                "pxor xmm0, xmmword ptr [{rk}]",
                a_rounds1!("aesdec", "aesdeclast"),
                "pxor xmm0, xmm11",
                "movdqu xmmword ptr [{p}], xmm0",
                "movdqa xmm11, xmm10",
                "add {p}, 16",
                "dec {s}",
                "jnz 2b",
                "movdqu xmmword ptr [{ch}], xmm11",
                a_clear!("0", "10", "11"),
                p = inout(reg) p.add(128 * groups) => _,
                s = inout(reg) singles => _,
                ch = in(reg) chain,
                rk = in(reg) rk,
                r = const R,
                last = const R * 16,
                out("xmm0") _, out("xmm10") _, out("xmm11") _,
                options(nostack),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Counter mode.
//
// The counter blocks are built in general-purpose registers and moved in with
// `movq` and `punpcklqdq` (SSE2; a byte shuffle would need SSSE3), never
// through memory. Each kernel runs whole groups of eight blocks; the caller
// runs a short last chunk through a zeroed 128-byte buffer of its own.

/// GCM's counter block `$i`: the first 12 bytes from `xmm10`'s low half,
/// then `{n} + $i`, 32 bits big-endian, wrapping.
macro_rules! a_ctr32_block {
    ($i:literal, $off:literal) => {
        concat!(
            "lea {t:e}, [{n} + ",
            $i,
            "]\n",
            "bswap {t:e}\n",
            "shl {t}, 32\n",
            "or {t}, {hb}\n",
            "movq xmm9, {t}\n",
            "movdqa xmm",
            $i,
            ", xmm10\n",
            "punpcklqdq xmm",
            $i,
            ", xmm9\n",
        )
    };
}

/// SP 800-38A's counter block `$i`: `{hi}:{lo}` plus `$i`, as one 128-bit
/// big-endian integer.
macro_rules! a_ctr_be_block {
    ($i:literal, $off:literal) => {
        concat!(
            "mov {t}, {lo}\n",
            "add {t}, ",
            $i,
            "\n",
            "mov {u}, {hi}\n",
            "adc {u}, 0\n",
            "bswap {t}\n",
            "bswap {u}\n",
            "movq xmm",
            $i,
            ", {u}\n",
            "movq xmm9, {t}\n",
            "punpcklqdq xmm",
            $i,
            ", xmm9\n",
        )
    };
}

/// AES-GCM-SIV's counter block `$i`: `{n} + $i`, 32 bits little-endian and
/// wrapping, then bytes 4..8 from `{lb}` and 8..16 from `xmm10`.
macro_rules! a_ctr_le32_block {
    ($i:literal, $off:literal) => {
        concat!(
            "lea {t:e}, [{n} + ",
            $i,
            "]\n",
            "or {t}, {lb}\n",
            "movq xmm",
            $i,
            ", {t}\n",
            "punpcklqdq xmm",
            $i,
            ", xmm10\n",
        )
    };
}

/// The rounds and the XOR into the data, common to the three counters.
macro_rules! a_ctr_group {
    () => {
        concat!(
            a_whiten8!(),
            a_rounds8!("aesenc", "aesenclast"),
            a_each!(a_xor_store),
            "add {p}, 128\n",
        )
    };
}

/// GCM's CTR (`inc32`) over `groups` (at least one) groups of eight blocks
/// at `p`, in place. The counter block is `lo` (bytes 0..8, little-endian),
/// `hb` (bytes 8..12, little-endian, in the low 32 bits) and `n` (the low 32
/// bits are the counter word, as an integer).
///
/// # Safety
///
/// - The CPU must have AES-NI.
/// - `p` must point to `128 * groups` readable and writable bytes, and
///   `groups` must be at least one.
/// - `rk` must point to the `R + 1` encryption round keys of a
///   [`super::x86::Keys`], 16-byte aligned; `R` is 10, 12 or 14.
#[inline(always)]
pub(super) unsafe fn ctr32<const R: usize>(
    p: *mut u8,
    groups: usize,
    lo: u64,
    hb: u64,
    n: u64,
    rk: *const u8,
) {
    debug_assert!(groups > 0);
    // SAFETY: as for `blocks`.
    unsafe {
        asm!(
            "movq xmm10, {lo}",
            "2:",
            a_each!(a_ctr32_block),
            a_ctr_group!(),
            "add {n}, 8",
            "dec {g}",
            "jnz 2b",
            a_clear!("0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10"),
            p = inout(reg) p => _,
            g = inout(reg) groups => _,
            n = inout(reg) n => _,
            lo = in(reg) lo,
            hb = in(reg) hb,
            t = out(reg) _,
            rk = in(reg) rk,
            r = const R,
            last = const R * 16,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _,
            options(nostack),
        );
    }
}

/// SP 800-38A's CTR over `groups` (at least one) groups of eight blocks at
/// `p`, in place, from the counter `hi:lo`, a 128-bit integer that the
/// blocks hold big-endian; it carries across all 128 bits.
///
/// # Safety
///
/// As for [`ctr32`].
#[inline(always)]
pub(super) unsafe fn ctr_be<const R: usize>(
    p: *mut u8,
    groups: usize,
    hi: u64,
    lo: u64,
    rk: *const u8,
) {
    debug_assert!(groups > 0);
    // SAFETY: as for `blocks`.
    unsafe {
        asm!(
            "2:",
            a_each!(a_ctr_be_block),
            a_ctr_group!(),
            "add {lo}, 8",
            "adc {hi}, 0",
            "dec {g}",
            "jnz 2b",
            a_clear!("0", "1", "2", "3", "4", "5", "6", "7", "8", "9"),
            p = inout(reg) p => _,
            g = inout(reg) groups => _,
            hi = inout(reg) hi => _,
            lo = inout(reg) lo => _,
            t = out(reg) _,
            u = out(reg) _,
            rk = in(reg) rk,
            r = const R,
            last = const R * 16,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _,
            options(nostack),
        );
    }
}

/// AES-GCM-SIV's CTR over `groups` (at least one) groups of eight blocks at
/// `p`, in place: the counter word `n` (low 32 bits), with `lb` the block's
/// bytes 0..8 little-endian with the low 32 bits clear, and `hi` its bytes
/// 8..16 little-endian.
///
/// # Safety
///
/// As for [`ctr32`].
#[inline(always)]
pub(super) unsafe fn ctr_le32<const R: usize>(
    p: *mut u8,
    groups: usize,
    lb: u64,
    hi: u64,
    n: u64,
    rk: *const u8,
) {
    debug_assert!(groups > 0);
    // SAFETY: as for `blocks`.
    unsafe {
        asm!(
            "movq xmm10, {hi}",
            "2:",
            a_each!(a_ctr_le32_block),
            a_ctr_group!(),
            "add {n}, 8",
            "dec {g}",
            "jnz 2b",
            a_clear!("0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10"),
            p = inout(reg) p => _,
            g = inout(reg) groups => _,
            n = inout(reg) n => _,
            lb = in(reg) lb,
            hi = in(reg) hi,
            t = out(reg) _,
            rk = in(reg) rk,
            r = const R,
            last = const R * 16,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _,
            options(nostack),
        );
    }
}

// ---------------------------------------------------------------------------
// XTS and OCB.

/// The XTS tweak in `xmm9` times alpha: `super::x86::xts_double`, with the
/// mask in `xmm11` and `xmm10` the temporary.
macro_rules! a_xts_double {
    () => {
        concat!(
            "pshufd xmm10, xmm9, 0x13\n",
            "psrad xmm10, 31\n",
            "pand xmm10, xmm11\n",
            "paddq xmm9, xmm9\n",
            "pxor xmm9, xmm10\n",
        )
    };
}

/// Block `$i` loaded and XORed with the tweak, which is parked in its place
/// and then doubled.
macro_rules! a_xts_in {
    ($i:literal, $off:literal) => {
        concat!(
            "movdqu xmm",
            $i,
            ", xmmword ptr [{p} + ",
            $off,
            "]\n",
            "pxor xmm",
            $i,
            ", xmm9\n",
            "movdqu xmmword ptr [{p} + ",
            $off,
            "], xmm9\n",
            a_xts_double!(),
        )
    };
}

/// Block `$i` XORed with the tweak parked in its place, and stored there.
macro_rules! a_parked_out {
    ($i:literal, $off:literal) => {
        concat!(
            "movdqu xmm10, xmmword ptr [{p} + ",
            $off,
            "]\n",
            "pxor xmm",
            $i,
            ", xmm10\n",
            "movdqu xmmword ptr [{p} + ",
            $off,
            "], xmm",
            $i,
            "\n",
        )
    };
}

/// XTS over `groups` groups of eight blocks at `p`, in place, then
/// `singles` blocks, from the enciphered tweak at `tweak`, which is left as
/// the tweak of the block after the last. Encrypts, or decrypts with `DEC`.
///
/// # Safety
///
/// - The CPU must have AES-NI.
/// - `p` must point to `(8 * groups + singles) * 16` readable and writable
///   bytes; `tweak` to 16 readable and writable bytes.
/// - `rk` must point to the `R + 1` round keys of a [`super::x86::Keys`]
///   (the encryption keys, or with `DEC` the inverse cipher's), 16-byte
///   aligned; `R` is 10, 12 or 14.
#[inline(always)]
pub(super) unsafe fn xts<const R: usize, const DEC: bool>(
    p: *mut u8,
    groups: usize,
    singles: usize,
    tweak: *mut u8,
    rk: *const u8,
) {
    macro_rules! kernel {
        ($e:literal, $l:literal) => {
            if groups > 0 {
                asm!(
                    "movdqu xmm9, xmmword ptr [{t}]",
                    "movdqa xmm11, xmmword ptr [{m}]",
                    "2:",
                    a_each!(a_xts_in),
                    a_whiten8!(),
                    a_rounds8!($e, $l),
                    a_each!(a_parked_out),
                    "add {p}, 128",
                    "dec {g}",
                    "jnz 2b",
                    "movdqu xmmword ptr [{t}], xmm9",
                    a_clear!("0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11"),
                    p = inout(reg) p => _,
                    g = inout(reg) groups => _,
                    t = in(reg) tweak,
                    m = in(reg) XTS_MASK.0.as_ptr(),
                    rk = in(reg) rk,
                    r = const R,
                    last = const R * 16,
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                    out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                    options(nostack),
                );
            }
            if singles > 0 {
                asm!(
                    "movdqu xmm9, xmmword ptr [{t}]",
                    "movdqa xmm11, xmmword ptr [{m}]",
                    "2:",
                    "movdqu xmm0, xmmword ptr [{p}]",
                    "pxor xmm0, xmm9",
                    "pxor xmm0, xmmword ptr [{rk}]",
                    a_rounds1!($e, $l),
                    "pxor xmm0, xmm9",
                    "movdqu xmmword ptr [{p}], xmm0",
                    a_xts_double!(),
                    "add {p}, 16",
                    "dec {s}",
                    "jnz 2b",
                    "movdqu xmmword ptr [{t}], xmm9",
                    a_clear!("0", "9", "10", "11"),
                    p = inout(reg) p.add(128 * groups) => _,
                    s = inout(reg) singles => _,
                    t = in(reg) tweak,
                    m = in(reg) XTS_MASK.0.as_ptr(),
                    rk = in(reg) rk,
                    r = const R,
                    last = const R * 16,
                    out("xmm0") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                    options(nostack),
                );
            }
        };
    }
    // SAFETY: as for `blocks`; the tweaks parked in the buffer are
    // overwritten by the output before the block ends.
    unsafe {
        if DEC {
            kernel!("aesdec", "aesdeclast");
        } else {
            kernel!("aesenc", "aesenclast");
        }
    }
}

/// OCB block `$i`: the block number advanced, its offset made from `L` at
/// its trailing zeros, the block loaded (and, encrypting, added to the
/// checksum), XORed with the offset, which is parked in its place.
#[cfg(not(ic_approved_only))]
macro_rules! a_ocb_in {
    ($i:literal, $off:literal) => {
        concat!(
            "add {n}, 1\n",
            "bsf {t}, {n}\n",
            "shl {t}, 4\n",
            "movdqu xmm11, xmmword ptr [{l} + {t}]\n",
            "pxor xmm9, xmm11\n",
            "movdqu xmm",
            $i,
            ", xmmword ptr [{p} + ",
            $off,
            "]\n",
            ".if {d} == 0\n",
            "pxor xmm10, xmm",
            $i,
            "\n",
            ".endif\n",
            "pxor xmm",
            $i,
            ", xmm9\n",
            "movdqu xmmword ptr [{p} + ",
            $off,
            "], xmm9\n",
        )
    };
}

/// OCB output `$i`: XORed with the offset parked in its place (and,
/// decrypting, added to the checksum), and stored there.
#[cfg(not(ic_approved_only))]
macro_rules! a_ocb_out {
    ($i:literal, $off:literal) => {
        concat!(
            "movdqu xmm11, xmmword ptr [{p} + ",
            $off,
            "]\n",
            "pxor xmm",
            $i,
            ", xmm11\n",
            ".if {d} != 0\n",
            "pxor xmm10, xmm",
            $i,
            "\n",
            ".endif\n",
            "movdqu xmmword ptr [{p} + ",
            $off,
            "], xmm",
            $i,
            "\n",
        )
    };
}

/// OCB's whole blocks (RFC 7253, sections 4.2 and 4.3) at `p`, in place:
/// `groups` groups of eight, then `singles`, from the offset at `offset` and
/// the checksum at `checksum`, both left as the last block's, and the number
/// of the last block done, `n`; returns the number of the last block done
/// here. `l` is the table of `L_i`. Encrypts, or decrypts with `DEC`.
///
/// # Safety
///
/// - The CPU must have AES-NI.
/// - `p` must point to `(8 * groups + singles) * 16` readable and writable
///   bytes; `offset` and `checksum` to 16 readable and writable bytes each,
///   and `l` to 64 readable blocks of 16 bytes.
/// - The block numbers `n + 1` to `n + 8 * groups + singles` must not wrap.
/// - `rk` must point to the `R + 1` round keys of a [`super::x86::Keys`]
///   (the encryption keys, or with `DEC` the inverse cipher's), 16-byte
///   aligned; `R` is 10, 12 or 14.
#[cfg(not(ic_approved_only))]
#[allow(clippy::too_many_arguments)]
#[inline(always)]
pub(super) unsafe fn ocb<const R: usize, const DEC: bool>(
    p: *mut u8,
    groups: usize,
    singles: usize,
    offset: *mut u8,
    checksum: *mut u8,
    n: u64,
    l: *const u8,
    rk: *const u8,
) -> u64 {
    let mut n = n;
    macro_rules! kernel {
        ($e:literal, $l:literal) => {
            if groups > 0 {
                asm!(
                    "movdqu xmm9, xmmword ptr [{off}]",
                    "movdqu xmm10, xmmword ptr [{sum}]",
                    "2:",
                    a_each!(a_ocb_in),
                    a_whiten8!(),
                    a_rounds8!($e, $l),
                    a_each!(a_ocb_out),
                    "add {p}, 128",
                    "dec {g}",
                    "jnz 2b",
                    "movdqu xmmword ptr [{off}], xmm9",
                    "movdqu xmmword ptr [{sum}], xmm10",
                    a_clear!("0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11"),
                    p = inout(reg) p => _,
                    g = inout(reg) groups => _,
                    n = inout(reg) n,
                    t = out(reg) _,
                    off = in(reg) offset,
                    sum = in(reg) checksum,
                    l = in(reg) l,
                    rk = in(reg) rk,
                    r = const R,
                    last = const R * 16,
                    d = const DEC as usize,
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                    out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                    options(nostack),
                );
            }
            if singles > 0 {
                asm!(
                    "movdqu xmm9, xmmword ptr [{off}]",
                    "movdqu xmm10, xmmword ptr [{sum}]",
                    "2:",
                    "add {n}, 1",
                    "bsf {t}, {n}",
                    "shl {t}, 4",
                    "movdqu xmm11, xmmword ptr [{l} + {t}]",
                    "pxor xmm9, xmm11",
                    "movdqu xmm0, xmmword ptr [{p}]",
                    ".if {d} == 0",
                    "pxor xmm10, xmm0",
                    ".endif",
                    "pxor xmm0, xmm9",
                    "pxor xmm0, xmmword ptr [{rk}]",
                    a_rounds1!($e, $l),
                    "pxor xmm0, xmm9",
                    ".if {d} != 0",
                    "pxor xmm10, xmm0",
                    ".endif",
                    "movdqu xmmword ptr [{p}], xmm0",
                    "add {p}, 16",
                    "dec {s}",
                    "jnz 2b",
                    "movdqu xmmword ptr [{off}], xmm9",
                    "movdqu xmmword ptr [{sum}], xmm10",
                    a_clear!("0", "9", "10", "11"),
                    p = inout(reg) p.add(128 * groups) => _,
                    s = inout(reg) singles => _,
                    n = inout(reg) n,
                    t = out(reg) _,
                    off = in(reg) offset,
                    sum = in(reg) checksum,
                    l = in(reg) l,
                    rk = in(reg) rk,
                    r = const R,
                    last = const R * 16,
                    d = const DEC as usize,
                    out("xmm0") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                    options(nostack),
                );
            }
        };
    }
    // SAFETY: as for `blocks`; `bsf` sees a nonzero block number, so its
    // result is at most 63 and the load is inside the table. The offsets
    // parked in the buffer are overwritten by the output before the block
    // ends.
    unsafe {
        if DEC {
            kernel!("aesdec", "aesdeclast");
        } else {
            kernel!("aesenc", "aesenclast");
        }
    }
    n
}
