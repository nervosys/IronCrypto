"""Generate crates/ic-hash/src/blake3/avx2.rs: eight BLAKE3 chunks at once,
one per 32-bit lane of the AVX2 registers, as one `asm!` block; and from the
same template, eight parent nodes at once, each one block of two chaining
values, so with lanes 64 bytes apart, no loop, counter zero and PARENT set.

    python scripts/gen_blake3_x86.py crates/ic-hash/src/blake3/avx2.rs

Why assembly rather than intrinsics: the sixteen words of eight states fill
all sixteen `ymm` registers, so the compiler, given intrinsics, keeps part of
the state on the stack and moves it with `vmovups`/`vmovaps`, and it is free
to pick float-domain forms (`vxorps`, `vorps`, `vunpcklps`, `vperm2f128`) for
the XORs and shuffles. Intel's data-operand-independent timing list names
none of those, and keyed BLAKE3 carries a key through every one of them.
Here every instruction is named: `vpaddd`, `vpxor`, `vpor`, `vpshufb`,
`vpsrld`, `vpslld`, `vpunpck{l,h}{dq,qdq}`, `vperm2i128`, `vpbroadcastd` and
`vmovdqu`.

The block, per 64-byte block of the eight chunks (sixteen times, a loop of
fixed length):

  transpose  word w of chunk c goes to lane c of message vector w: two 8x8
             transposes (words 0-7, then 8-15) into the 512-byte scratch
             area, on all sixteen registers.
  load       ymm0-7 the chaining values (vector i is word i of all eight),
             ymm8-11 the IV broadcast, ymm12/13 each lane's chunk counter,
             ymm14 the block length (64), ymm15 this block's flags.
  rounds     seven, each the four column G functions and then the four
             diagonal ones, interleaved four wide. Message words are memory
             operands. Rotations by 16 and 8 are byte shuffles; those by 12
             and 7 need a temporary, and all sixteen registers hold state, so
             ymm8's value is parked in the scratch slot after the area and
             restored, as in BLAKE3's own assembly.
  feed       chaining value i = v[i] ^ v[i + 8], back to memory.

Then the eight chaining values are transposed back, one per chunk, and every
register is zeroed. Nothing is indexed by data and the only branch is the
loop's count.
"""
import sys

# BLAKE3's message permutation; the schedule row for round r is it applied r times.
PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]


def schedule():
    rows = [list(range(16))]
    for _ in range(6):
        prev = rows[-1]
        rows.append([prev[PERM[i]] for i in range(16)])
    return rows


Y = [f"ymm{i}" for i in range(16)]
# Offsets into the constant table K (see the Rust side).
ROT16, ROT8, IV, BLEN = 0, 32, 64, 96
TMP = 512  # the scratch slot after the 16 message vectors


def transpose(rows_in, out_store):
    """8x8 transpose of 32-bit words. rows_in: 8 load instructions filling
    ymm0-7; out_store(j, reg) stores result row j from reg."""
    o = list(rows_in)
    r = Y[0:8]
    t = Y[8:16]
    for k in range(4):
        o.append(f"vpunpckldq {t[2*k]}, {r[2*k]}, {r[2*k+1]}")
        o.append(f"vpunpckhdq {t[2*k+1]}, {r[2*k]}, {r[2*k+1]}")
    # t0=lo(r0,r1) t1=hi(r0,r1) t2=lo(r2,r3) t3=hi(r2,r3), t4..t7 likewise.
    u = r  # reuse ymm0-7
    for base in (0, 4):
        o.append(f"vpunpcklqdq {u[base+0]}, {t[base+0]}, {t[base+2]}")
        o.append(f"vpunpckhqdq {u[base+1]}, {t[base+0]}, {t[base+2]}")
        o.append(f"vpunpcklqdq {u[base+2]}, {t[base+1]}, {t[base+3]}")
        o.append(f"vpunpckhqdq {u[base+3]}, {t[base+1]}, {t[base+3]}")
    # u0..u3: words 0,1,2,3 of rows 0-3 (low lane) and 4,5,6,7 (high lane);
    # u4..u7 the same for rows 4-7.
    w = t  # reuse ymm8-15
    for j in range(4):
        o.append(f"vperm2i128 {w[j]}, {u[j]}, {u[j+4]}, 0x20")
        o.append(f"vperm2i128 {w[j+4]}, {u[j]}, {u[j+4]}, 0x31")
    for j in range(8):
        o.append(out_store(j, w[j]))
    return o


def g4(cols, mx, my):
    """Four G functions at once. cols: four (a, b, c, d) register-index tuples.
    mx, my: four message word indices each."""
    o = []
    A = [Y[c[0]] for c in cols]
    B = [Y[c[1]] for c in cols]
    C = [Y[c[2]] for c in cols]
    D = [Y[c[3]] for c in cols]

    def rot_shift(n):
        # ymm8 is always one of the four c registers; park it.
        res = [f"vmovdqu ymmword ptr [{{m}} + {TMP}], ymm8"]
        for b in B:
            res.append(f"vpsrld ymm8, {b}, {n}")
            res.append(f"vpslld {b}, {b}, {32 - n}")
            res.append(f"vpor {b}, {b}, ymm8")
        res.append(f"vmovdqu ymm8, ymmword ptr [{{m}} + {TMP}]")
        return res

    for half, (msg, rot_bytes, rot_bits) in enumerate(((mx, ROT16, 12), (my, ROT8, 7))):
        for i in range(4):
            o.append(f"vpaddd {A[i]}, {A[i]}, {B[i]}")
            o.append(f"vpaddd {A[i]}, {A[i]}, ymmword ptr [{{m}} + {32 * msg[i]}]")
        for i in range(4):
            o.append(f"vpxor {D[i]}, {D[i]}, {A[i]}")
            o.append(f"vpshufb {D[i]}, {D[i]}, ymmword ptr [{{k}} + {rot_bytes}]")
        for i in range(4):
            o.append(f"vpaddd {C[i]}, {C[i]}, {D[i]}")
        for i in range(4):
            o.append(f"vpxor {B[i]}, {B[i]}, {C[i]}")
        o += rot_shift(rot_bits)
    return o


def compress_block():
    o = []
    for i in range(8):
        o.append(f"vmovdqu {Y[i]}, ymmword ptr [{{h}} + {32 * i}]")
    for i in range(4):
        o.append(f"vpbroadcastd {Y[8 + i]}, dword ptr [{{k}} + {IV + 4 * i}]")
    o.append("vmovdqu ymm12, ymmword ptr [{ctr}]")
    o.append("vmovdqu ymm13, ymmword ptr [{ctr} + 32]")
    o.append(f"vpbroadcastd ymm14, dword ptr [{{k}} + {BLEN}]")
    o.append("vpbroadcastd ymm15, dword ptr [{fl}]")
    for s in schedule():
        o += g4([(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15)],
                [s[0], s[2], s[4], s[6]], [s[1], s[3], s[5], s[7]])
        o += g4([(0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)],
                [s[8], s[10], s[12], s[14]], [s[9], s[11], s[13], s[15]])
    for i in range(8):
        o.append(f"vpxor {Y[i]}, {Y[i]}, {Y[i + 8]}")
        o.append(f"vmovdqu ymmword ptr [{{h}} + {32 * i}], {Y[i]}")
    return o


def body(stride, blocks):
    """Lane c's input starts `stride` bytes after lane c - 1's, and holds
    `blocks` blocks: whole chunks (1024, 16), looped, or parent nodes (64, 1),
    whose block is two chaining values side by side."""
    # The key, broadcast: row i of the chaining values is key word i in every lane.
    o = []
    for i in range(8):
        o.append(f"vpbroadcastd {Y[i]}, dword ptr [{{key}} + {4 * i}]")
        o.append(f"vmovdqu ymmword ptr [{{h}} + {32 * i}], {Y[i]}")
    if blocks > 1:
        o.append("2:")
    for half in (0, 1):
        loads = [f"vmovdqu {Y[c]}, ymmword ptr [{{inp}} + {stride * c + 32 * half}]" for c in range(8)]
        o += transpose(loads, lambda j, reg, half=half:
                       f"vmovdqu ymmword ptr [{{m}} + {32 * (j + 8 * half)}], {reg}")
    o += compress_block()
    if blocks > 1:
        o += ["add {inp}, 64", "add {fl}, 4", "dec {n}", "jnz 2b"]
    # The chaining values back to one per chunk: row i of h is word i of all
    # eight, so the same transpose turns it into chunk j's eight words.
    loads = [f"vmovdqu {Y[i]}, ymmword ptr [{{h}} + {32 * i}]" for i in range(8)]
    o += transpose(loads, lambda j, reg: f"vmovdqu ymmword ptr [{{dst}} + {32 * j}], {reg}")
    # Every register zeroed, and the working memory overwritten with zeroes
    # from inside the block, where no compiler can drop the stores.
    for r in Y:
        o.append(f"vpxor {r}, {r}, {r}")
    for i in range(17):
        o.append(f"vmovdqu ymmword ptr [{{m}} + {32 * i}], ymm0")
    for i in range(8):
        o.append(f"vmovdqu ymmword ptr [{{h}} + {32 * i}], ymm0")
    o.append("vzeroupper")
    return o


HEADER = """//! Eight BLAKE3 chunks, or eight parent nodes, at once, one per lane of the
//! AVX2 registers, in assembly on all sixteen `ymm` registers.
//!
//! GENERATED by `scripts/gen_blake3_x86.py`; edit that, not this. The
//! generator's docstring describes the block's structure and why it is
//! assembly rather than intrinsics: every instruction is named, and all of
//! them are integer-domain forms (`vpaddd`, `vpxor`, `vpor`, `vpshufb`,
//! `vpsrld`, `vpslld`, `vpunpck*`, `vperm2i128`, `vpbroadcastd`, `vmovdqu`).
//!
//! [`hash8`] computes what `ChunkState` computes for eight whole, non-root
//! chunks with consecutive counters, and [`parents8`] what `parent_output`
//! computes for eight non-root parent nodes; the tests in `super` hold both
//! to those, in all three modes. The two blocks are one template: a parent is
//! one block, two chaining values side by side, so its lanes are 64 bytes
//! apart where a chunk's are 1024, there is no loop, the counter is zero and
//! the flags carry `PARENT`.
//!
//! Constant time: additions, XORs, ORs, shifts and byte shuffles at fixed
//! registers and fixed offsets, and in [`hash8_avx2`] one loop of sixteen
//! passes. Each block zeroes the sixteen registers and overwrites its working
//! memory before it ends; the chaining values it writes out are the caller's
//! to wipe.

use core::arch::asm;
use core::mem::MaybeUninit;

/// The table the block reads its constants from: the byte shuffles that rotate
/// each 32-bit lane right by 16 and by 8, the first four IV words, and the
/// block length.
#[repr(C, align(32))]
struct Constants([u8; 32], [u8; 32], [u32; 8], [u32; 8]);

/// A `vpshufb` mask rotating each 32-bit lane right by `bytes` bytes.
const fn rot_mask(bytes: usize) -> [u8; 32] {
    let mut m = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        m[i] = ((i & !3) + ((i + bytes) & 3)) as u8;
        i += 1;
    }
    m
}

static K: Constants = Constants(
    rot_mask(2),
    rot_mask(1),
    [
        super::IV[0],
        super::IV[1],
        super::IV[2],
        super::IV[3],
        0,
        0,
        0,
        0,
    ],
    [super::BLOCK_LEN as u32, 0, 0, 0, 0, 0, 0, 0],
);

/// Hash eight whole chunks, `input[1024 * c..][..1024]` for `c` in `0..8`,
/// each under `key` and `flags`, with chunk counters `counter + c`, and write
/// chunk `c`'s chaining value to `out[c]`. None is the root.
///
/// Returns false, writing nothing, if the CPU lacks AVX2.
#[cfg(feature = "std")]
#[allow(unsafe_code)]
pub(super) fn hash8(
    input: &[u8; 8 * super::CHUNK_LEN],
    key: &[u32; 8],
    counter: u64,
    flags: u32,
    out: &mut [[u32; 8]; 8],
) -> bool {
    if !crate::sha2::avx2() {
        return false;
    }
    // SAFETY: `avx2()` has just checked the one precondition.
    unsafe { hash8_avx2(input, key, counter, flags, out) };
    true
}

/// [`hash8`] without the feature test.
///
/// # Safety
///
/// The CPU must support AVX2.
#[allow(unsafe_code)]
pub(super) unsafe fn hash8_avx2(
    input: &[u8; 8 * super::CHUNK_LEN],
    key: &[u32; 8],
    counter: u64,
    flags: u32,
    out: &mut [[u32; 8]; 8],
) {
    // Lane `c`'s counter, low words then high words.
    let mut ctr = [0u32; 16];
    let (low, high) = ctr.split_at_mut(8);
    for (c, (lo, hi)) in (0u64..).zip(low.iter_mut().zip(high.iter_mut())) {
        let n = counter.wrapping_add(c);
        *lo = n as u32;
        *hi = (n >> 32) as u32;
    }
    let mut block_flags = [flags; 16];
    block_flags[0] |= super::CHUNK_START;
    block_flags[15] |= super::CHUNK_END;
    // Sixteen message vectors, then the slot `ymm8` is parked in; and the
    // chaining values, row `i` word `i` of all eight. Left uninitialised: the
    // block writes every word before reading it, and zeroes both at the end.
    let mut scratch = MaybeUninit::<[u32; 8 * 17]>::uninit();
    let mut cv = MaybeUninit::<[u32; 64]>::uninit();
    // SAFETY: the caller guarantees AVX2. The block reads the 8192 bytes of
    // `input`, the 32 of `key`, the 64 of `ctr`, the 64 of `block_flags`
    // (stepping 4 bytes for each of the sixteen blocks) and the 128 of `K`;
    // it writes, then reads, then zeroes the 544 bytes of `scratch` and the 256
    // of `cv`, and writes the 256 of `out`. Each is a live allocation of
    // exactly that size. It names all sixteen vector registers, declares them
    // clobbered, and zeroes them.
    unsafe {
        asm!(
BODY
            inp = inout(reg) input.as_ptr() => _,
            fl = inout(reg) block_flags.as_ptr() => _,
            n = inout(reg) 16usize => _,
            key = in(reg) key.as_ptr(),
            m = in(reg) scratch.as_mut_ptr().cast::<u32>(),
            h = in(reg) cv.as_mut_ptr().cast::<u32>(),
            ctr = in(reg) ctr.as_ptr(),
            k = in(reg) core::ptr::addr_of!(K),
            dst = in(reg) out.as_mut_ptr(),
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _, out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _, out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _, out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
        );
    }
}

/// Compress eight parent nodes, node `i`'s block being `children[2 * i]`
/// then `children[2 * i + 1]`, each under `key` and `flags | PARENT`, and
/// write node `i`'s chaining value to `out[i]`. None is the root.
///
/// Returns false, writing nothing, if the CPU lacks AVX2.
#[cfg(feature = "std")]
#[allow(unsafe_code)]
pub(super) fn parents8(
    children: &[[u32; 8]; 16],
    key: &[u32; 8],
    flags: u32,
    out: &mut [[u32; 8]; 8],
) -> bool {
    if !crate::sha2::avx2() {
        return false;
    }
    // SAFETY: `avx2()` has just checked the one precondition.
    unsafe { parents8_avx2(children, key, flags, out) };
    true
}

/// [`parents8`] without the feature test.
///
/// # Safety
///
/// The CPU must support AVX2.
#[allow(unsafe_code)]
pub(super) unsafe fn parents8_avx2(
    children: &[[u32; 8]; 16],
    key: &[u32; 8],
    flags: u32,
    out: &mut [[u32; 8]; 8],
) {
    // A parent node's counter is zero.
    let ctr = [0u32; 16];
    let block_flags = flags | super::PARENT;
    // As in `hash8_avx2`: written before read, zeroed by the block.
    let mut scratch = MaybeUninit::<[u32; 8 * 17]>::uninit();
    let mut cv = MaybeUninit::<[u32; 64]>::uninit();
    // SAFETY: the caller guarantees AVX2. The block reads the 512 bytes of
    // `children` (eight blocks of 64), the 32 of `key`, the 64 of `ctr`, the 4
    // of `block_flags` and the 128 of `K`; it writes, then reads, then zeroes
    // the 544 bytes of `scratch` and the 256 of `cv`, and writes the 256 of
    // `out`. Each is a live allocation of at least that size. It names all
    // sixteen vector registers, declares them clobbered, and zeroes them.
    unsafe {
        asm!(
PARENTS
            inp = in(reg) children.as_ptr(),
            fl = in(reg) core::ptr::addr_of!(block_flags),
            key = in(reg) key.as_ptr(),
            m = in(reg) scratch.as_mut_ptr().cast::<u32>(),
            h = in(reg) cv.as_mut_ptr().cast::<u32>(),
            ctr = in(reg) ctr.as_ptr(),
            k = in(reg) core::ptr::addr_of!(K),
            dst = in(reg) out.as_mut_ptr(),
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _, out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _, out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _, out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
        );
    }
}
"""


def main():
    chunks, parents = body(1024, 16), body(64, 1)

    def text(lines):
        return "\n".join(f'            "{l}",' for l in lines)

    out = HEADER.replace("BODY", text(chunks)).replace("PARENTS", text(parents))
    open(sys.argv[1], "w", encoding="utf-8", newline="\n").write(out)
    print(f"{sys.argv[1]}: {len(chunks)} and {len(parents)} instructions")


if __name__ == "__main__":
    main()
