//! AES key expansion by AES-NI, as inline assembly: FIPS 197 section 5.2's
//! `KeyExpansion` for AES-128, -192 and -256, and the equivalent inverse
//! cipher's round keys from it through `AESIMC` (section 5.3.5), each written
//! straight into a [`super::x86::Keys`].
//!
//! # Shape
//!
//! One `asm!` block a key length, straight-line: no loop, no branch, nothing
//! indexed. `AESKEYGENASSIST` applies `SubWord` (and `RotWord` and the round
//! constant, an immediate) to a word of the last round key; the running XOR
//! of section 5.2's recurrence is `pslldq` and `pxor`. Each round key is
//! stored to the encryption keys the moment it exists, and its `AESIMC` to
//! its place in the inverse cipher's, reversed; the first and last are
//! copied without it. The key is loaded with `movdqu`, so it need not be
//! aligned; the round keys are `Keys`' arrays of `__m128i`, which are.
//!
//! `xmm0`..`xmm5` and nothing else: they exist on 32-bit x86 as well, and
//! this one kernel serves both. Each block declares them clobbered, touches
//! no stack, and ends by zeroing every one with `pxor`, so no round key
//! outlives it in a register (the callers in `aes` also clear after it,
//! `ic_core::vregs`). Every instruction is legacy SSE2 in the integer domain
//! or AES-NI: the 192-bit schedule's half-block shuffles are `punpcklqdq`
//! and `psrldq`, not the `shufpd` of Intel's white paper. Nothing branches
//! on, or indexes memory by, the key.
//!
//! # Trusting it
//!
//! This is a second expansion beside [`super::portable::Schedule`], the one
//! the portable backend runs. It is held to that one over many random keys
//! of each length, both schedules, and to every word of FIPS 197
//! Appendix A's three examples (`aes::tests`).

use core::arch::asm;

/// `$x` XORed with itself shifted up by one, two and three words: each word
/// becomes the XOR of itself and every word below it, which is
/// `w[i - Nk] ^ w[i - Nk + 1] ^ ...` taken along a round key. Uses `xmm4`.
macro_rules! k_prefix {
    ($x:literal) => {
        concat!(
            "movdqa xmm4, ",
            $x,
            "\n",
            "pslldq xmm4, 4\n",
            "pxor ",
            $x,
            ", xmm4\n",
            "pslldq xmm4, 4\n",
            "pxor ",
            $x,
            ", xmm4\n",
            "pslldq xmm4, 4\n",
            "pxor ",
            $x,
            ", xmm4\n",
        )
    };
}

/// Round key `$x` to the encryption keys at `$e`, without deriving the
/// equivalent inverse cipher's round key (for encryption-only modes such as
/// AES-GCM).
macro_rules! k_store_enc {
    ($x:literal, $e:literal) => {
        concat!("movdqa xmmword ptr [{enc} + ", $e, "], ", $x, "\n")
    };
}

/// Round key `$x` to the encryption keys at `$e`, and its `AESIMC` to the
/// inverse cipher's at `$d`. Uses `xmm5`.
macro_rules! k_store {
    ($x:literal, $e:literal, $d:literal) => {
        concat!(
            "movdqa xmmword ptr [{enc} + ",
            $e,
            "], ",
            $x,
            "\n",
            "aesimc xmm5, ",
            $x,
            "\n",
            "movdqa xmmword ptr [{dec} + ",
            $d,
            "], xmm5\n",
        )
    };
}

/// The first or last round key `$x`, to both schedules unchanged.
macro_rules! k_store_plain {
    ($x:literal, $e:literal, $d:literal) => {
        concat!(
            "movdqa xmmword ptr [{enc} + ",
            $e,
            "], ",
            $x,
            "\n",
            "movdqa xmmword ptr [{dec} + ",
            $d,
            "], ",
            $x,
            "\n",
        )
    };
}

/// AES-128's next round key in `xmm1`, from the last, with round constant
/// `$rc`.
macro_rules! k128 {
    ($rc:literal) => {
        concat!(
            "aeskeygenassist xmm2, xmm1, ",
            $rc,
            "\n",
            "pshufd xmm2, xmm2, 0xff\n",
            k_prefix!("xmm1"),
            "pxor xmm1, xmm2\n",
        )
    };
}

/// AES-256's next even round key in `xmm1`, from `xmm1` two back and
/// `xmm3` the last: `SubWord(RotWord(..))` of `xmm3`'s top word, with `$rc`.
macro_rules! k256_even {
    ($rc:literal) => {
        concat!(
            "aeskeygenassist xmm2, xmm3, ",
            $rc,
            "\n",
            "pshufd xmm2, xmm2, 0xff\n",
            k_prefix!("xmm1"),
            "pxor xmm1, xmm2\n",
        )
    };
}

/// AES-256's next odd round key in `xmm3`: `SubWord` alone of `xmm1`'s top
/// word (the `i mod 8 = 4` case), which is `AESKEYGENASSIST`'s word 2.
macro_rules! k256_odd {
    () => {
        concat!(
            "aeskeygenassist xmm2, xmm1, 0x0\n",
            "pshufd xmm2, xmm2, 0xaa\n",
            k_prefix!("xmm3"),
            "pxor xmm3, xmm2\n",
        )
    };
}

/// AES-192's next six words, with round constant `$rc`: `xmm1` holds four
/// and `xmm3`'s low half two; the next four replace `xmm1` and the next two
/// `xmm3`'s low half. `xmm3`'s high half is never stored: the shuffles below
/// take only low halves from it, and `AESKEYGENASSIST` reads its word 1.
macro_rules! k192 {
    ($rc:literal) => {
        concat!(
            "aeskeygenassist xmm2, xmm3, ",
            $rc,
            "\n",
            "pshufd xmm2, xmm2, 0x55\n",
            k_prefix!("xmm1"),
            "pxor xmm1, xmm2\n",
            "pshufd xmm2, xmm1, 0xff\n",
            "movdqa xmm4, xmm3\n",
            "pslldq xmm4, 4\n",
            "pxor xmm3, xmm4\n",
            "pxor xmm3, xmm2\n",
        )
    };
}

/// AES-192's step that completes two round keys: the two words `xmm3` held
/// before it (saved in `xmm0`) and `xmm1`'s low two, then `xmm1`'s high two
/// and `xmm3`'s new low two, stored at `$e1`/`$d1` and `$e2`/`$d2`.
macro_rules! k192_pair {
    ($rc:literal, $e1:literal, $d1:literal, $e2:literal, $d2:literal) => {
        concat!(
            "movdqa xmm0, xmm3\n",
            k192!($rc),
            "punpcklqdq xmm0, xmm1\n",
            k_store!("xmm0", $e1, $d1),
            "movdqa xmm0, xmm1\n",
            "psrldq xmm0, 8\n",
            "punpcklqdq xmm0, xmm3\n",
            k_store!("xmm0", $e2, $d2),
        )
    };
}

/// AES-192's pair step for encryption-only schedules, storing only to `enc`.
macro_rules! k192_pair_enc {
    ($rc:literal, $e1:literal, $e2:literal) => {
        concat!(
            "movdqa xmm0, xmm3\n",
            k192!($rc),
            "punpcklqdq xmm0, xmm1\n",
            k_store_enc!("xmm0", $e1),
            "movdqa xmm0, xmm1\n",
            "psrldq xmm0, 8\n",
            "punpcklqdq xmm0, xmm3\n",
            k_store_enc!("xmm0", $e2),
        )
    };
}

/// Zero the registers the encryption-only kernels use (`xmm0`..`xmm4`).
macro_rules! k_clear_enc {
    () => {
        concat!(
            "pxor xmm0, xmm0\n",
            "pxor xmm1, xmm1\n",
            "pxor xmm2, xmm2\n",
            "pxor xmm3, xmm3\n",
            "pxor xmm4, xmm4\n",
        )
    };
}

/// Zero the registers the kernels use.
macro_rules! k_clear {
    () => {
        concat!(
            "pxor xmm0, xmm0\n",
            "pxor xmm1, xmm1\n",
            "pxor xmm2, xmm2\n",
            "pxor xmm3, xmm3\n",
            "pxor xmm4, xmm4\n",
            "pxor xmm5, xmm5\n",
        )
    };
}

/// AES-128: the 11 round keys of the 16 bytes at `key` to `enc`, and the
/// inverse cipher's to `dec`.
///
/// # Safety
///
/// - The CPU must have AES-NI.
/// - `key` must point to 16 readable bytes.
/// - `enc` and `dec` must each point to 176 writable bytes, 16-byte aligned.
#[inline(always)]
pub(super) unsafe fn expand128(key: *const u8, enc: *mut u8, dec: *mut u8) {
    // SAFETY: the caller upholds the contract above, which covers every
    // memory access; the block names its registers, declares them
    // clobbered, touches no stack and zeroes them at the end.
    unsafe {
        asm!(
            "movdqu xmm1, xmmword ptr [{key}]",
            k_store_plain!("xmm1", "0", "160"),
            k128!("0x01"),
            k_store!("xmm1", "16", "144"),
            k128!("0x02"),
            k_store!("xmm1", "32", "128"),
            k128!("0x04"),
            k_store!("xmm1", "48", "112"),
            k128!("0x08"),
            k_store!("xmm1", "64", "96"),
            k128!("0x10"),
            k_store!("xmm1", "80", "80"),
            k128!("0x20"),
            k_store!("xmm1", "96", "64"),
            k128!("0x40"),
            k_store!("xmm1", "112", "48"),
            k128!("0x80"),
            k_store!("xmm1", "128", "32"),
            k128!("0x1b"),
            k_store!("xmm1", "144", "16"),
            k128!("0x36"),
            k_store_plain!("xmm1", "160", "0"),
            k_clear!(),
            key = in(reg) key,
            enc = in(reg) enc,
            dec = in(reg) dec,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _,
            options(nostack, preserves_flags),
        );
    }
}

/// AES-192: the 13 round keys of the 24 bytes at `key` to `enc`, and the
/// inverse cipher's to `dec`.
///
/// # Safety
///
/// - The CPU must have AES-NI.
/// - `key` must point to 24 readable bytes.
/// - `enc` and `dec` must each point to 208 writable bytes, 16-byte aligned.
#[inline(always)]
pub(super) unsafe fn expand192(key: *const u8, enc: *mut u8, dec: *mut u8) {
    // SAFETY: as for `expand128`.
    unsafe {
        asm!(
            "movdqu xmm1, xmmword ptr [{key}]",
            "movq xmm3, qword ptr [{key} + 16]",
            k_store_plain!("xmm1", "0", "192"),
            k192_pair!("0x01", "16", "176", "32", "160"),
            k192!("0x02"),
            k_store!("xmm1", "48", "144"),
            k192_pair!("0x04", "64", "128", "80", "112"),
            k192!("0x08"),
            k_store!("xmm1", "96", "96"),
            k192_pair!("0x10", "112", "80", "128", "64"),
            k192!("0x20"),
            k_store!("xmm1", "144", "48"),
            k192_pair!("0x40", "160", "32", "176", "16"),
            k192!("0x80"),
            k_store_plain!("xmm1", "192", "0"),
            k_clear!(),
            key = in(reg) key,
            enc = in(reg) enc,
            dec = in(reg) dec,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _,
            options(nostack, preserves_flags),
        );
    }
}

/// AES-256: the 15 round keys of the 32 bytes at `key` to `enc`, and the
/// inverse cipher's to `dec`.
///
/// # Safety
///
/// - The CPU must have AES-NI.
/// - `key` must point to 32 readable bytes.
/// - `enc` and `dec` must each point to 240 writable bytes, 16-byte aligned.
#[inline(always)]
pub(super) unsafe fn expand256(key: *const u8, enc: *mut u8, dec: *mut u8) {
    // SAFETY: as for `expand128`.
    unsafe {
        asm!(
            "movdqu xmm1, xmmword ptr [{key}]",
            "movdqu xmm3, xmmword ptr [{key} + 16]",
            k_store_plain!("xmm1", "0", "224"),
            k_store!("xmm3", "16", "208"),
            k256_even!("0x01"),
            k_store!("xmm1", "32", "192"),
            k256_odd!(),
            k_store!("xmm3", "48", "176"),
            k256_even!("0x02"),
            k_store!("xmm1", "64", "160"),
            k256_odd!(),
            k_store!("xmm3", "80", "144"),
            k256_even!("0x04"),
            k_store!("xmm1", "96", "128"),
            k256_odd!(),
            k_store!("xmm3", "112", "112"),
            k256_even!("0x08"),
            k_store!("xmm1", "128", "96"),
            k256_odd!(),
            k_store!("xmm3", "144", "80"),
            k256_even!("0x10"),
            k_store!("xmm1", "160", "64"),
            k256_odd!(),
            k_store!("xmm3", "176", "48"),
            k256_even!("0x20"),
            k_store!("xmm1", "192", "32"),
            k256_odd!(),
            k_store!("xmm3", "208", "16"),
            k256_even!("0x40"),
            k_store_plain!("xmm1", "224", "0"),
            k_clear!(),
            key = in(reg) key,
            enc = in(reg) enc,
            dec = in(reg) dec,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _,
            options(nostack, preserves_flags),
        );
    }
}

/// AES-128: the 11 encryption round keys of the 16 bytes at `key` to `enc`,
/// without computing the inverse cipher's `AESIMC` schedule.
///
/// # Safety
///
/// - The CPU must have AES-NI.
/// - `key` must point to 16 readable bytes.
/// - `enc` must point to 176 writable bytes, 16-byte aligned.
#[inline(always)]
pub(super) unsafe fn expand128_enc(key: *const u8, enc: *mut u8) {
    // SAFETY: the caller upholds the contract above, which covers every
    // memory access; the block names its registers, declares them
    // clobbered, touches no stack and zeroes them at the end.
    unsafe {
        asm!(
            "movdqu xmm1, xmmword ptr [{key}]",
            k_store_enc!("xmm1", "0"),
            k128!("0x01"),
            k_store_enc!("xmm1", "16"),
            k128!("0x02"),
            k_store_enc!("xmm1", "32"),
            k128!("0x04"),
            k_store_enc!("xmm1", "48"),
            k128!("0x08"),
            k_store_enc!("xmm1", "64"),
            k128!("0x10"),
            k_store_enc!("xmm1", "80"),
            k128!("0x20"),
            k_store_enc!("xmm1", "96"),
            k128!("0x40"),
            k_store_enc!("xmm1", "112"),
            k128!("0x80"),
            k_store_enc!("xmm1", "128"),
            k128!("0x1b"),
            k_store_enc!("xmm1", "144"),
            k128!("0x36"),
            k_store_enc!("xmm1", "160"),
            k_clear_enc!(),
            key = in(reg) key,
            enc = in(reg) enc,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _,
            options(nostack, preserves_flags),
        );
    }
}

/// AES-192: the 13 encryption round keys of the 24 bytes at `key` to `enc`,
/// without computing the inverse cipher's `AESIMC` schedule.
///
/// # Safety
///
/// - The CPU must have AES-NI.
/// - `key` must point to 24 readable bytes.
/// - `enc` must point to 208 writable bytes, 16-byte aligned.
#[inline(always)]
pub(super) unsafe fn expand192_enc(key: *const u8, enc: *mut u8) {
    // SAFETY: as for `expand128_enc`.
    unsafe {
        asm!(
            "movdqu xmm1, xmmword ptr [{key}]",
            "movq xmm3, qword ptr [{key} + 16]",
            k_store_enc!("xmm1", "0"),
            k192_pair_enc!("0x01", "16", "32"),
            k192!("0x02"),
            k_store_enc!("xmm1", "48"),
            k192_pair_enc!("0x04", "64", "80"),
            k192!("0x08"),
            k_store_enc!("xmm1", "96"),
            k192_pair_enc!("0x10", "112", "128"),
            k192!("0x20"),
            k_store_enc!("xmm1", "144"),
            k192_pair_enc!("0x40", "160", "176"),
            k192!("0x80"),
            k_store_enc!("xmm1", "192"),
            k_clear_enc!(),
            key = in(reg) key,
            enc = in(reg) enc,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _,
            options(nostack, preserves_flags),
        );
    }
}

/// AES-256: the 15 encryption round keys of the 32 bytes at `key` to `enc`,
/// without computing the inverse cipher's `AESIMC` schedule.
///
/// # Safety
///
/// - The CPU must have AES-NI.
/// - `key` must point to 32 readable bytes.
/// - `enc` must point to 240 writable bytes, 16-byte aligned.
#[inline(always)]
pub(super) unsafe fn expand256_enc(key: *const u8, enc: *mut u8) {
    // SAFETY: as for `expand128_enc`.
    unsafe {
        asm!(
            "movdqu xmm1, xmmword ptr [{key}]",
            "movdqu xmm3, xmmword ptr [{key} + 16]",
            k_store_enc!("xmm1", "0"),
            k_store_enc!("xmm3", "16"),
            k256_even!("0x01"),
            k_store_enc!("xmm1", "32"),
            k256_odd!(),
            k_store_enc!("xmm3", "48"),
            k256_even!("0x02"),
            k_store_enc!("xmm1", "64"),
            k256_odd!(),
            k_store_enc!("xmm3", "80"),
            k256_even!("0x04"),
            k_store_enc!("xmm1", "96"),
            k256_odd!(),
            k_store_enc!("xmm3", "112"),
            k256_even!("0x08"),
            k_store_enc!("xmm1", "128"),
            k256_odd!(),
            k_store_enc!("xmm3", "144"),
            k256_even!("0x10"),
            k_store_enc!("xmm1", "160"),
            k256_odd!(),
            k_store_enc!("xmm3", "176"),
            k256_even!("0x20"),
            k_store_enc!("xmm1", "192"),
            k256_odd!(),
            k_store_enc!("xmm3", "208"),
            k256_even!("0x40"),
            k_store_enc!("xmm1", "224"),
            k_clear_enc!(),
            key = in(reg) key,
            enc = in(reg) enc,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _,
            options(nostack, preserves_flags),
        );
    }
}
