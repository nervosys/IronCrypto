#!/usr/bin/env python3
"""Generate the MULX/ADCX/ADOX field kernels for P-521 and Curve448.

    python scripts/gen_adx_521_448.py            # write the Rust and the maps
    python scripts/gen_adx_521_448.py --check    # simulate, write nothing, and
                                                 # compare the committed files

Writes crates/ic-ec/src/adx_521_448.rs and scripts/adx_521_448_proof_map/*.json.

# What the kernels are

Multiplication and squaring in two fields, each one straight-line `asm!`
block over saturated 64-bit words:

- GF(2^448 - 2^224 - 1), seven words. Any seven words are a value: every
  kernel accepts any 448-bit input and returns a 448-bit output congruent to
  the result. 2^448 = 2^224 + 1 folds the high half back.
- GF(2^521 - 1), nine words. Inputs below 2^525 (word 8 below 2^13), outputs
  below 2^521 + 2^9. 2^521 = 1 folds the high half back.

The product is row by row, `a * b[i]` for each word of `b`, on two carry
chains: the low halves of the products on the carry flag (`adcx`), the high
halves on the overflow flag (`adox`). A row's lowest word is final as soon as
its first product is added, so it is stored to `out` and its register takes
the row's new top word: seven (nine) registers hold the window. The squaring
makes each cross product once, then doubles the cross products on the carry
chain while it adds the squares of the words on the overflow chain.

# What is checked here

Every instruction is simulated on Python integers, flags included: a carry or
overflow flag read before an instruction defines it, a register read before
it is written, or a write outside `out` stops the script. Each kernel runs on
extreme inputs (zero, one, p - 1, p, p + 1, all ones, every word at its bound
alone, each input's bound itself) in every pairing, and on random inputs at
and below its bound; every output is compared with the product modulo p
computed on integers, and checked against the output bound. Nothing is
written unless all of it agrees. The Rust tests compare the kernels with the
portable fields (`ed448::Fe`, `nist::p521_58::Fe`) over every pairing of a
few hundred operands.

# The proof maps

`scripts/adx_521_448_proof_map/<kernel>.json` is what a functional proof of a
kernel needs: the field and its fold, the input and output bounds, which
register holds which pointer, every instruction with its text and a note of
what it computes, every `mulx` with the words it multiplies and the column of
the product, and the column each window register holds at the end of each
row. `--check` fails if the Rust file or any map differs from what this
script would write.
"""

import json
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUST448 = os.path.join(ROOT, "crates", "ic-ec", "src", "x448", "adx", "kernels.rs")
RUSTED = os.path.join(ROOT, "crates", "ic-ec", "src", "ed448", "adx", "kernels.rs")
RUST521 = os.path.join(ROOT, "crates", "ic-ec", "src", "nist", "p521_58", "adx", "kernels.rs")
# P-521's doubling and mixed addition as blocks: a doubling 20 percent faster
# than the portable one in one process, the mixed addition at parity, and
# ECDH, signing and verification at parity end to end. Not written into the
# crate unless this is set.
P521_WRITTEN = False
MAPS = os.path.join(ROOT, "scripts", "adx_521_448_proof_map")

M64 = (1 << 64) - 1
P448 = (1 << 448) - (1 << 224) - 1
P521 = (1 << 521) - 1


class SimError(Exception):
    pass


class Mem:
    """A memory operand: `qword ptr [base + off]`."""

    def __init__(self, base, off):
        self.base, self.off = base, off

    def text(self):
        return f"qword ptr [{self.base} + {self.off}]" if self.off else f"qword ptr [{self.base}]"


def M(slot, j):
    """Word `j` of the field element at `slot`, a (base register, byte offset)."""
    return Mem(slot[0], slot[1] + 8 * j)


def opnd(x):
    if isinstance(x, Mem):
        return x.text()
    if isinstance(x, int):
        return str(x)
    return x


class Kernel:
    """A straight-line instruction list with notes, and its simulator."""

    def __init__(self, name):
        self.name = name
        self.ins = []        # (mnemonic, operands, note)
        self.products = []   # (index, x word, y word, column) per mulx
        self.rows = []       # (after instruction, {register: column})
        self.section = None  # the field operation being emitted, in a step

    def op(self, mn, *args, note=""):
        self.ins.append((mn, list(args), note))
        return len(self.ins) - 1

    def mulx(self, hi, lo, src, x, y, col, note=""):
        i = self.op("mulx", hi, lo, src, note=note)
        self.products.append((i, x, y, col, self.section))

    def text(self):
        out = []
        for mn, args, _ in self.ins:
            if mn == "comment":
                out.append(("comment", args[0]))
            else:
                out.append(("ins", f"{mn} " + ", ".join(opnd(a) for a in args) if args else mn))
        return out

    # The simulator. `regs` maps register names to values; pointer registers
    # map to ("ptr", name). Memory is a dict (name, byte offset) -> value.
    def run(self, regs, mem, writable):
        regs = dict(regs)
        mem = dict(mem)
        flags = {"CF": None, "OF": None}
        stack = []

        def rd(x):
            if isinstance(x, int):
                return x & M64
            if isinstance(x, Mem):
                base = regs.get(x.base)
                if not (isinstance(base, tuple) and base[0] == "ptr"):
                    raise SimError(f"{self.name}: address through {x.base}, not a pointer")
                key = (base[1], x.off)
                if key not in mem:
                    raise SimError(f"{self.name}: read of {key}, never written")
                return mem[key]
            v = regs.get(full(x))
            if v is None:
                raise SimError(f"{self.name}: read of {x} before it is written")
            if isinstance(v, tuple):
                raise SimError(f"{self.name}: pointer {x} used as data")
            return v

        def wr(x, v):
            if isinstance(x, Mem):
                base = regs.get(x.base)
                if not (isinstance(base, tuple) and base[0] == "ptr"):
                    raise SimError(f"{self.name}: address through {x.base}, not a pointer")
                if base[1] not in writable:
                    raise SimError(f"{self.name}: write through {base[1]}")
                mem[(base[1], x.off)] = v & M64
            else:
                regs[full(x)] = v & M64

        def flag(f):
            if flags[f] is None:
                raise SimError(f"{self.name}: {f} read while undefined")
            return flags[f]

        for n, (mn, a, _) in enumerate(self.ins):
            if mn == "comment":
                continue
            if mn == "mov":
                if isinstance(a[1], str) and isinstance(regs.get(a[1]), tuple):
                    raise SimError(f"{self.name}: pointer copied")
                wr(a[0], rd(a[1]))
            elif mn == "mulx":
                if a[0] == a[1]:
                    raise SimError(f"{self.name}: mulx with one destination")
                p = rd("rdx") * rd(a[2])
                lo, hi = p & M64, p >> 64
                wr(a[1], lo)
                wr(a[0], hi)
            elif mn in ("adcx", "adox"):
                f = "CF" if mn == "adcx" else "OF"
                if isinstance(a[0], Mem):
                    raise SimError(f"{self.name}: {mn} to memory")
                s = rd(a[0]) + rd(a[1]) + flag(f)
                wr(a[0], s)
                flags[f] = s >> 64
            elif mn in ("add", "adc"):
                c = flag("CF") if mn == "adc" else 0
                s = rd(a[0]) + rd(a[1]) + c
                wr(a[0], s)
                flags["CF"] = s >> 64
                flags["OF"] = None
            elif mn in ("sub", "sbb"):
                c = flag("CF") if mn == "sbb" else 0
                s = rd(a[0]) - rd(a[1]) - c
                wr(a[0], s)
                flags["CF"] = 1 if s < 0 else 0
                flags["OF"] = None
            elif mn == "xor":
                wr(a[0], 0 if a[0] == a[1] else rd(a[0]) ^ rd(a[1]))
                flags["CF"] = flags["OF"] = 0
            elif mn == "and":
                wr(a[0], rd(a[0]) & rd(a[1]))
                flags["CF"] = flags["OF"] = 0
            elif mn == "test":
                rd(a[0]), rd(a[1])
                flags["CF"] = flags["OF"] = 0
            elif mn == "shr":
                wr(a[0], rd(a[0]) >> a[1])
                flags["CF"] = flags["OF"] = None
            elif mn == "shl":
                wr(a[0], rd(a[0]) << a[1])
                flags["CF"] = flags["OF"] = None
            elif mn == "shrd":
                k = a[2]
                wr(a[0], (rd(a[0]) >> k) | (rd(a[1]) << (64 - k)))
                flags["CF"] = flags["OF"] = None
            elif mn == "shld":
                k = a[2]
                wr(a[0], (rd(a[0]) << k) | (rd(a[1]) >> (64 - k)))
                flags["CF"] = flags["OF"] = None
            elif mn == "neg":
                v = rd(a[0])
                wr(a[0], -v)
                flags["CF"] = 1 if v else 0
                flags["OF"] = None
            elif mn == "push":
                stack.append(regs.get(a[0]))
            elif mn == "pop":
                regs[a[0]] = stack.pop()
            else:
                raise SimError(f"{self.name}: no model for {mn}")
        if stack:
            raise SimError(f"{self.name}: stack not balanced")
        return regs, mem


def load(mem, name, words):
    for i, w in enumerate(words):
        mem[(name, 8 * i)] = w


def words_of(x, n):
    return [(x >> (64 * i)) & M64 for i in range(n)]


def value_of(ws):
    return sum(w << (64 * i) for i, w in enumerate(ws))


# --------------------------------------------------------------------------
# The product, row by row on two carry chains.
#
# `pool` is the registers the window may use, `tmp` the one that takes each
# product's low half (rax). Row 0 writes each high half straight into the
# next column's register; every later row adds into the window, low halves
# on CF and high halves on OF, and its last product's high half goes to the
# register its first column vacated. Returns {column: register} for the
# columns left in registers, columns n .. 2n - 1; columns 0 .. n - 1 are in
# `out`.


def product_rows(k, n, a, b, out, pool, tmp="rax"):
    free = list(pool)
    win = {}
    # Row 0.
    k.op("comment", f"Row 0: columns 0 to {n} = a * b[0].")
    k.op("mov", "rdx", M(b, 0), note="b[0]")
    win[0] = free.pop(0)
    win[1] = free.pop(0)
    k.mulx(win[1], win[0], M(a, 0), 0, 0, 0, note="a[0] b[0]: columns 0, 1")
    k.op("mov", M(out, 0), win[0], note="column 0 final")
    free.append(win.pop(0))
    for j in range(1, n):
        win[j + 1] = free.pop(0)
        k.mulx(win[j + 1], tmp, M(a, j), j, 0, j, note=f"a[{j}] b[0]: columns {j}, {j + 1}")
        k.op("adc" if j > 1 else "add", win[j], tmp, note=f"column {j} += low half")
    k.op("adc", win[n], 0, note=f"column {n} += carry")
    k.rows.append((len(k.ins) - 1, {r: c for c, r in win.items()}))
    for i in range(1, n):
        k.op("comment", f"Row {i}: columns {i} to {i + n} += a * b[{i}].")
        k.op("mov", "rdx", M(b, i), note=f"b[{i}]")
        k.op("xor", "eax", "eax", note="CF = OF = 0")
        h = free.pop(0)
        for j in range(n):
            c = i + j
            if j < n - 1:
                k.mulx(h, tmp, M(a, j), j, i, c, note=f"a[{j}] b[{i}]: columns {c}, {c + 1}")
                k.op("adcx", win[c], tmp, note=f"column {c} += low half (CF)")
                k.op("adox", win[c + 1], h, note=f"column {c + 1} += high half (OF)")
                if j == 0:
                    k.op("mov", M(out, i), win[i], note=f"column {i} final")
                    top = win.pop(i)
            else:
                k.mulx(top, tmp, M(a, j), j, i, c, note=f"a[{j}] b[{i}]: columns {c}, {c + 1}; high half is column {c + 1}")
                k.op("adcx", win[c], tmp, note=f"column {c} += low half (CF)")
                k.op("mov", "eax", 0, note="zero, flags kept")
                k.op("adox", top, "rax", note=f"column {c + 1} += OF")
                k.op("adcx", top, "rax", note=f"column {c + 1} += CF")
                win[c + 1] = top
        free.append(h)
        k.rows.append((len(k.ins) - 1, {r: c for c, r in win.items()}))
    return win, free


# The squaring: cross products a[i] a[j], i < j, row by row (row i is
# a[i] * a[i+1 .. n-1]); column k of the cross sum is final after row
# (k - 1) // 2. Columns below n go to `out`, the rest stay in registers.
# Then r = 2 * cross + sum of a[i]^2 at column 2i: the doubling on CF, the
# squares on OF.


def square_rows(k, n, a, out, pool, tmp="rax"):
    free = list(pool)
    win = {}
    stored = set()

    def retire(c):
        if c < n:
            k.op("mov", M(out, c), win[c], note=f"cross column {c} final")
            free.append(win.pop(c))
            stored.add(c)

    k.op("comment", f"Cross row 0: columns 1 to {n} = a[0] * a[1..{n}].")
    k.op("mov", "rdx", M(a, 0), note="a[0]")
    win[1] = free.pop(0)
    win[2] = free.pop(0)
    k.mulx(win[2], win[1], M(a, 1), 1, 0, 1, note="a[1] a[0]: columns 1, 2")
    for j in range(2, n):
        win[j + 1] = free.pop(0)
        k.mulx(win[j + 1], tmp, M(a, j), j, 0, j, note=f"a[{j}] a[0]: columns {j}, {j + 1}")
        k.op("adc" if j > 2 else "add", win[j], tmp, note=f"column {j} += low half")
    k.op("adc", win[n], 0, note=f"column {n} += carry")
    retire(1)
    retire(2)
    k.rows.append((len(k.ins) - 1, {r: c for c, r in win.items()}))
    for i in range(1, n - 1):
        k.op("comment", f"Cross row {i}: columns {2 * i + 1} to {i + n} += a[{i}] * a[{i + 1}..{n}].")
        k.op("mov", "rdx", M(a, i), note=f"a[{i}]")
        k.op("xor", "eax", "eax", note="CF = OF = 0")
        top = free.pop(0)
        h = free.pop(0) if i + 1 < n - 1 else None
        for j in range(i + 1, n):
            c = i + j
            if j < n - 1:
                k.mulx(h, tmp, M(a, j), j, i, c, note=f"a[{j}] a[{i}]: columns {c}, {c + 1}")
                k.op("adcx", win[c], tmp, note=f"column {c} += low half (CF)")
                k.op("adox", win[c + 1], h, note=f"column {c + 1} += high half (OF)")
            else:
                k.mulx(top, tmp, M(a, j), j, i, c, note=f"a[{j}] a[{i}]: columns {c}, {c + 1}; high half is column {c + 1}")
                k.op("adcx", win[c], tmp, note=f"column {c} += low half (CF)")
                k.op("mov", "eax", 0, note="zero, flags kept")
                k.op("adox", top, "rax", note=f"column {c + 1} += OF")
                k.op("adcx", top, "rax", note=f"column {c + 1} += CF")
                win[c + 1] = top
        if h is not None:
            free.append(h)
        retire(2 * i + 1)
        retire(2 * i + 2)
        k.rows.append((len(k.ins) - 1, {r: c for c, r in win.items()}))
    k.op("comment", "Doubling (CF) and the squares a[i]^2 at column 2i (OF).")
    dl, dh, t = tmp, free.pop(0), free.pop(0)
    k.op("xor", "eax", "eax", note="CF = OF = 0")
    for i in range(n):
        k.op("mov", "rdx", M(a, i), note=f"a[{i}]")
        k.mulx(dh, dl, "rdx", i, i, 2 * i, note=f"a[{i}]^2: columns {2 * i}, {2 * i + 1}")
        for c, d in ((2 * i, dl), (2 * i + 1, dh)):
            if c == 0:
                k.op("mov", M(out, 0), dl, note="column 0 = low half of a[0]^2")
                continue
            if c < n:
                k.op("mov", t, M(out, c), note=f"cross column {c}")
                k.op("adcx", t, t, note=f"column {c} doubled (CF)")
                k.op("adox", t, d, note=f"column {c} += square (OF)")
                k.op("mov", M(out, c), t, note=f"column {c} final")
            elif c < 2 * n - 1:
                k.op("adcx", win[c], win[c], note=f"column {c} doubled (CF)")
                k.op("adox", win[c], d, note=f"column {c} += square (OF)")
            else:
                # Column 2n - 1 has no cross product: it is the high half
                # of a[n-1]^2 and the two carries, in that half's register.
                k.op("mov", "eax", 0, note="zero, flags kept")
                k.op("adcx", dh, "rax", note=f"column {c} = square + CF")
                k.op("adox", dh, "rax", note=f"column {c} += OF")
                win[c] = dh
    free += [t]
    k.rows.append((len(k.ins) - 1, {r: c for c, r in win.items()}))
    return win, free


# --------------------------------------------------------------------------
# Reductions.


def reduce448(k, out, h, free):
    """Columns 7..13 in registers `h` (h[0] is column 7), columns 0..6 in
    `out`: write a seven-word value congruent to the 896-bit product.

    With H the high half and L the low, H = H_lo + H_hi 2^224 and
    2^448 = 2^224 + 1:

        L + H 2^448 = L + H + H 2^224 = L + H + H_lo 2^224 + H_hi 2^448
                    = L + (H + H_hi) + (H_lo + H_hi) 2^224.

    W = H + H_hi in place over `h`; T = H_lo + H_hi has W's words 0 to 2 as
    its words 0 to 2, and its word 3 is W's word 3 less H's word 3 above bit
    32 (below 2^33, so exact). W's carry, at 2^448 = 2^224 * 2^224, goes into
    T at 2^224, which is word 3 bit 32. Then L + W + T 2^224 on two chains,
    and the carry out of all of it, below 8, folds at 2^0 and 2^224; a
    second fold takes the one carry that can leave the first, and leaves
    none: when the first fold carries, what it leaves is below 8 (2^224 + 1).
    """
    g, u0, u1, u2, u3 = free[:5]
    k.op("comment", "Reduction: L + H 2^448 = L + (H + H_hi) + (H_lo + H_hi) 2^224.")
    k.op("mov", g, h[3], note="H word 3")
    k.op("shr", g, 32)
    k.op("shl", g, 32, note="H word 3 above bit 32 (H_hi's low half-word)")
    for i, (u, s) in enumerate(((u0, h[4]), (u1, h[5]), (u2, h[6]))):
        k.op("mov", u, h[3 + i])
        k.op("shrd", u, s, 32, note=f"H_hi word {i}")
    k.op("mov", u3, h[6])
    k.op("shr", u3, 32, note="H_hi word 3")
    k.op("add", h[0], u0, note="W = H + H_hi")
    k.op("adc", h[1], u1)
    k.op("adc", h[2], u2)
    k.op("adc", h[3], u3)
    k.op("mov", u3, 0, note="zero, flags kept")
    k.op("adc", h[4], 0)
    k.op("adc", h[5], 0)
    k.op("adc", h[6], 0)
    k.op("adc", u3, 0, note="C = W's carry, at 2^448")
    c = u3
    k.op("sub", g, h[3])
    k.op("neg", g, note="T word 3 = W word 3 - (H word 3 above bit 32), below 2^33")
    k.op("shl", c, 32)
    k.op("add", g, c, note="T word 3 += C 2^32: C 2^448 = (C 2^224) 2^224")
    t3 = g
    v3, v4, v5 = u0, u1, u2
    k.op("mov", v3, h[0])
    k.op("shl", v3, 32, note="T 2^224 word 3")
    k.op("mov", v4, h[1])
    k.op("shld", v4, h[0], 32, note="T 2^224 word 4")
    k.op("mov", v5, h[2])
    k.op("shld", v5, h[1], 32, note="T 2^224 word 5")
    v7 = c
    k.op("mov", v7, t3)
    k.op("shr", v7, 32, note="T 2^224 word 7, at 2^448")
    k.op("shld", t3, h[2], 32, note="T 2^224 word 6")
    v6 = t3
    k.op("test", v7, v7, note="CF = OF = 0")
    for i in range(7):
        k.op("adcx", h[i], M(out, i), note=f"word {i} += L (CF)")
        if i >= 3:
            v = {3: v3, 4: v4, 5: v5, 6: v6}[i]
            k.op("adox", h[i], v, note=f"word {i} += T 2^224 (OF)")
            if i == 3:
                z = v3
                k.op("mov", z, 0, note="zero, flags kept")
    k.op("adcx", v7, z, note="carry at 2^448 += CF")
    k.op("adox", v7, z, note="carry at 2^448 += OF; below 8")
    fold448(k, h, v7, u1)
    for i in range(7):
        k.op("mov", M(out, i), h[i], note=f"result word {i}")


def fold448(k, w, c, t):
    """Fold `c`, a carry at 2^448 below 2^32, into the seven words `w`:
    2^448 = 2^224 + 1, so `c` is added at word 0 and at word 3 bit 32. That
    can carry once more, and only when the sum wrapped, which leaves it
    below c (2^224 + 1); words 4 to 6 are then zero and word 3 is below
    2^64 - 2^33, so the second fold ends at word 3 with no carry out. `t`
    is scratch; `c` ends zero or one, its value spent."""
    k.op("mov", t, c)
    k.op("shl", t, 32, note="fold: carry at 2^224 is word 3 bit 32")
    k.op("add", w[0], c, note="fold: carry at 2^0")
    k.op("mov", c, 0, note="zero, flags kept")
    k.op("adc", w[1], 0)
    k.op("adc", w[2], 0)
    k.op("adc", w[3], t)
    k.op("adc", w[4], 0)
    k.op("adc", w[5], 0)
    k.op("adc", w[6], 0)
    k.op("adc", c, 0, note="carry out of the fold: 0 or 1")
    k.op("mov", t, c)
    k.op("shl", t, 32, note="second fold: below 2^224 + 1 when it carried")
    k.op("add", w[0], c)
    k.op("adc", w[1], 0)
    k.op("adc", w[2], 0)
    k.op("adc", w[3], t, note="no carry out of word 3")


def unfold448(k, w, c, t):
    """Subtract `c` times 2^448 = 2^224 + 1 from the seven words `w`, for a
    borrow `c` (0 or 1) out of a subtraction whose result wrapped: the
    words hold the difference plus 2^448. A second borrow happens only when
    they were below 2^224 + 1, and then what is left is at least
    2^448 - 2^224 - 1, words 4 to 6 all ones; taking 2^224 + 1 again ends
    at word 3 with no borrow out."""
    k.op("mov", t, c)
    k.op("shl", t, 32, note="unfold: borrow at 2^224 is word 3 bit 32")
    k.op("sub", w[0], c, note="unfold: borrow at 2^0")
    k.op("mov", c, 0, note="zero, flags kept")
    k.op("sbb", w[1], 0)
    k.op("sbb", w[2], 0)
    k.op("sbb", w[3], t)
    k.op("sbb", w[4], 0)
    k.op("sbb", w[5], 0)
    k.op("sbb", w[6], 0)
    k.op("adc", c, 0, note="borrow out of the unfold: 0 or 1")
    k.op("mov", t, c)
    k.op("shl", t, 32, note="second unfold")
    k.op("sub", w[0], c)
    k.op("sbb", w[1], 0)
    k.op("sbb", w[2], 0)
    k.op("sbb", w[3], t, note="no borrow out of word 3")


def add448(k, o, a, b, w, c, t):
    """o = a + b over seven words, the carry folded: any seven words."""
    k.op("comment", f"add: [{o[1]}] = [{a[1]}] + [{b[1]}]")
    for i in range(7):
        k.op("mov", w[i], M(a, i))
    k.op("add", w[0], M(b, 0))
    for i in range(1, 7):
        k.op("adc", w[i], M(b, i))
    k.op("mov", c, 0, note="zero, flags kept")
    k.op("adc", c, 0, note="carry at 2^448")
    fold448(k, w, c, t)
    for i in range(7):
        k.op("mov", M(o, i), w[i])


def sub448(k, o, a, b, w, c, t):
    """o = a - b over seven words, the borrow unfolded: any seven words."""
    k.op("comment", f"sub: [{o[1]}] = [{a[1]}] - [{b[1]}]")
    for i in range(7):
        k.op("mov", w[i], M(a, i))
    k.op("sub", w[0], M(b, 0))
    for i in range(1, 7):
        k.op("sbb", w[i], M(b, i))
    k.op("mov", c, 0, note="zero, flags kept")
    k.op("adc", c, 0, note="borrow at 2^448")
    unfold448(k, w, c, t)
    for i in range(7):
        k.op("mov", M(o, i), w[i])


def mul_small_add448(k, o, a, e, small, w, top, h, t):
    """o = a + small * e, `small` below 2^32: the products' low halves on CF,
    high halves on OF, into `a`'s words; the top word, below 2^33, folds."""
    if a is None:
        k.op("comment", f"mul_small: [{o[1]}] = {small} [{e[1]}]")
        for i in range(7):
            k.op("mov", w[i], 0)
    else:
        k.op("comment", f"mul_small_add: [{o[1]}] = [{a[1]}] + {small} [{e[1]}]")
        for i in range(7):
            k.op("mov", w[i], M(a, i))
    k.op("mov", "edx", small)
    k.op("mov", top, 0)
    k.op("test", top, top, note="CF = OF = 0")
    ws = w + [top]
    for j in range(7):
        k.mulx(h, "rax", M(e, j), j, -1, j, note=f"{small} e[{j}]: words {j}, {j + 1}")
        k.op("adcx", ws[j], "rax")
        k.op("adox", ws[j + 1], h)
    k.op("mov", "eax", 0, note="zero, flags kept")
    k.op("adcx", top, "rax")
    k.op("adox", top, "rax", note="carry at 2^448, below 2^33")
    fold448(k, w, top, t)
    for i in range(7):
        k.op("mov", M(o, i), w[i])


def cswap448(k, x, y, mask, r1, r2, t):
    """Swap the elements at `x` and `y` where `mask` is all ones, keep them
    where it is zero: an xor of the masked difference, word by word."""
    k.op("comment", f"cswap [{x[1]}], [{y[1]}] under the mask")
    for i in range(7):
        k.op("mov", r1, M(x, i))
        k.op("mov", r2, M(y, i))
        k.op("mov", t, r1)
        k.op("xor", t, r2)
        k.op("and", t, mask)
        k.op("xor", r1, t)
        k.op("xor", r2, t)
        k.op("mov", M(x, i), r1)
        k.op("mov", M(y, i), r2)


def reduce521(k, out, h, free):
    """Columns 9..17 in registers `h` (h[0] is column 9), columns 0..8 in
    `out`: write nine words congruent to the product, below 2^521 + 2^9.

    hi = P >> 521 and lo = P mod 2^521; 2^521 = 1, so P = lo + hi. The sum
    is below 2^521 + 2^529 for inputs below 2^525; its bits from 521 up,
    below 2^9, fold once more, and what that leaves is below 2^521 + 2^9.
    """
    x, y = free[:2]
    k.op("comment", "Reduction: P = lo + hi, lo = P mod 2^521, hi = P >> 521.")
    k.op("mov", x, M(out, 8), note="column 8")
    k.op("mov", y, x)
    k.op("and", y, 0x1FF, note="lo word 8: column 8's low 9 bits")
    k.op("shrd", x, h[0], 9, note="hi word 0")
    for i in range(8):
        k.op("shrd", h[i], h[i + 1], 9, note=f"hi word {i + 1}")
    k.op("add", x, M(out, 0), note="lo + hi")
    for i in range(7):
        k.op("adc", h[i], M(out, (i + 1)))
    k.op("adc", h[7], y, note="word 8 of lo + hi, below 2^18")
    r = [x] + h[:8]
    k.op("mov", y, r[8])
    k.op("shr", y, 9, note="bits 521 and up")
    k.op("and", r[8], 0x1FF)
    k.op("add", r[0], y, note="fold at 2^521 = 1")
    for i in range(1, 9):
        k.op("adc", r[i], 0)
    for i in range(9):
        k.op("mov", M(out, i), r[i], note=f"result word {i}")


# --------------------------------------------------------------------------
# The kernels.

POOL448 = ["r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
POOL521 = ["r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rbx", "rbp"]


def k_p448_mul():
    k = Kernel("p448_mul")
    win, free = product_rows(k, 7, ("rsi", 0), ("rcx", 0), ("rdi", 0), POOL448)
    h = [win[c] for c in range(7, 14)]
    reduce448(k, ("rdi", 0), h, free + ["rax", "rdx", "rsi", "rcx"])
    return k


def k_p448_sqr():
    k = Kernel("p448_sqr")
    win, free = square_rows(k, 7, ("rsi", 0), ("rdi", 0), POOL448 + ["rcx"])
    h = [win[c] for c in range(7, 14)]
    reduce448(k, ("rdi", 0), h, [r for r in free if r != "rax"] + ["rax", "rdx", "rsi"])
    return k


def save(k):
    k.op("push", "rbx", note="rbx and rbp are the compiler's; saved and restored")
    k.op("push", "rbp")


def restore(k):
    k.op("pop", "rbp")
    k.op("pop", "rbx")


def k_p521_mul():
    k = Kernel("p521_mul")
    save(k)
    win, free = product_rows(k, 9, ("rsi", 0), ("rcx", 0), ("rdi", 0), POOL521)
    h = [win[c] for c in range(9, 18)]
    reduce521(k, ("rdi", 0), h, free + ["rax", "rdx", "rsi", "rcx"])
    restore(k)
    return k


def k_p521_sqr():
    k = Kernel("p521_sqr")
    save(k)
    win, free = square_rows(k, 9, ("rsi", 0), ("rdi", 0), POOL521 + ["rcx"])
    h = [win[c] for c in range(9, 18)]
    reduce521(k, ("rdi", 0), h, [r for r in free if r != "rax"] + ["rax", "rdx", "rsi"])
    restore(k)
    return k


# --------------------------------------------------------------------------
# X448's ladder step as one block over a workspace of 64-byte slots.

A24 = 39081
X448_SLOTS = ["x1", "x2", "z2", "x3", "z3", "a", "b", "c", "d", "aa", "bb",
              "e", "da", "cb", "t1", "t2"]
X448_WS = 8 * len(X448_SLOTS)


def x448_slot(name):
    return ("rdi", 64 * X448_SLOTS.index(name))


def mul448(k, o, a, b, pool):
    win, free = product_rows(k, 7, a, b, o, pool)
    reduce448(k, o, [win[c] for c in range(7, 14)], free + ["rax", "rdx"])


def sqr448(k, o, a, pool):
    win, free = square_rows(k, 7, a, o, pool)
    reduce448(k, o, [win[c] for c in range(7, 14)], [r for r in free if r != "rax"] + ["rax", "rdx"])


def k_x448_step():
    """RFC 7748 section 5's step, after the conditional swap of (x2, z2) and
    (x3, z3) by the mask in rsi, all ones or zero:

        A = x2 + z2, AA = A^2, B = x2 - z2, BB = B^2, E = AA - BB,
        C = x3 + z3, D = x3 - z3, DA = D A, CB = C B,
        x3 = (DA + CB)^2, z3 = x1 (DA - CB)^2, x2 = AA BB,
        z2 = E (AA + a24 E).
    """
    k = Kernel("x448_ladder_step")
    S = x448_slot
    real_op = k.op

    def op(mn, *args, note=""):
        if mn == "comment" and not args[0].startswith(("Row", "Cross", "Reduction", "Doubling")):
            k.section = args[0]
        return real_op(mn, *args, note=note)
    k.op = op
    p10 = ["r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rcx", "rsi"]
    cswap448(k, S("x2"), S("x3"), "rsi", "r8", "r9", "r10")
    cswap448(k, S("z2"), S("z3"), "rsi", "r8", "r9", "r10")
    w, c, t = p10[:7], p10[7], p10[8]
    add448(k, S("a"), S("x2"), S("z2"), w, c, t)
    sub448(k, S("b"), S("x2"), S("z2"), w, c, t)
    add448(k, S("c"), S("x3"), S("z3"), w, c, t)
    sub448(k, S("d"), S("x3"), S("z3"), w, c, t)
    k.op("comment", "AA = A^2")
    sqr448(k, S("aa"), S("a"), p10)
    k.op("comment", "BB = B^2")
    sqr448(k, S("bb"), S("b"), p10)
    k.op("comment", "DA = D A")
    mul448(k, S("da"), S("d"), S("a"), p10)
    k.op("comment", "CB = C B")
    mul448(k, S("cb"), S("c"), S("b"), p10)
    sub448(k, S("e"), S("aa"), S("bb"), w, c, t)
    add448(k, S("t1"), S("da"), S("cb"), w, c, t)
    sub448(k, S("t2"), S("da"), S("cb"), w, c, t)
    k.op("comment", "x3 = (DA + CB)^2")
    sqr448(k, S("x3"), S("t1"), p10)
    k.op("comment", "(DA - CB)^2, into A's slot")
    sqr448(k, S("a"), S("t2"), p10)
    k.op("comment", "z3 = x1 (DA - CB)^2")
    mul448(k, S("z3"), S("x1"), S("a"), p10)
    k.op("comment", "x2 = AA BB")
    mul448(k, S("x2"), S("aa"), S("bb"), p10)
    mul_small_add448(k, S("b"), S("aa"), S("e"), A24, w, p10[7], p10[8], p10[9])
    k.op("comment", "z2 = E (AA + a24 E)")
    mul448(k, S("z2"), S("e"), S("b"), p10)
    return k


def x448_step_ref(x1, x2, z2, x3, z3, swap):
    p = P448
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    a = (x2 + z2) % p
    aa = a * a % p
    b = (x2 - z2) % p
    bb = b * b % p
    e = (aa - bb) % p
    c = (x3 + z3) % p
    d = (x3 - z3) % p
    da = d * a % p
    cb = c * b % p
    return dict(x3=(da + cb) ** 2 % p, z3=x1 * (da - cb) ** 2 % p, x2=aa * bb % p,
                z2=e * (aa + A24 * e) % p)


def check_x448_step(trials):
    k = k_x448_step()
    rng = random.Random("x448-step")
    # With the field's extremes, the words that carry or borrow through
    # every word of a sum or difference: 2^64 + (2^448 - 1) ends with an
    # all-ones low word when the carry out of the top folds back in.
    edges = [0, 1, P448 - 1, P448, P448 + 1, (1 << 448) - 1, (1 << 448) - (1 << 224),
             1 << 224, (1 << 224) - 1, 1 << 447, 1 << 64, (1 << 448) - (1 << 64),
             (1 << 447) - 1]
    cases = []
    for _ in range(trials):
        cases.append([rng.choice(edges) if rng.random() < 0.3 else rng.randrange(1 << 448)
                      for _ in range(5)] + [rng.randrange(2)])
    for x in edges:
        for y in edges:
            cases.append([x, y, x, y, y, 0])
            cases.append([y, x, y, x, x, 1])
    for x1, x2, z2, x3, z3, swap in cases:
        regs = {r: None for r in REGS}
        regs["rdi"] = ("ptr", "ws")
        regs["rsi"] = M64 if swap else 0
        mem = {("ws", 8 * i): 0xA5A5A5A5A5A5A5A5 for i in range(X448_WS)}
        for name, v in (("x1", x1), ("x2", x2), ("z2", z2), ("x3", x3), ("z3", z3)):
            load_slot(mem, x448_slot(name), v)
        _, m2 = k.run(regs, mem, writable={"ws"})
        want = x448_step_ref(x1, x2, z2, x3, z3, swap)
        for name in ("x2", "z2", "x3", "z3"):
            got = value_of([m2[("ws", x448_slot(name)[1] + 8 * i)] for i in range(7)])
            if got % P448 != want[name]:
                raise SimError(f"x448 step: wrong {name}")
        if value_of([m2[("ws", 8 * i)] for i in range(7)]) != x1:
            raise SimError("x448 step: x1 changed")
    return k


def load_slot(mem, slot, v):
    for i, w in enumerate(words_of(v, 7)):
        mem[("ws", slot[1] + 8 * i)] = w



# --------------------------------------------------------------------------
# Ed448's group operations, RFC 8032 section 5.2.4, each one block over a
# workspace of 64-byte slots: the accumulator (X : Y : Z), the copy of the
# point added, and scratch.

D_ABS = 39081   # d = -39081
ED448_SLOTS = ["x", "y", "z", "qx", "qy", "qz", "a", "b", "c", "d", "e", "f",
               "g", "h", "t1", "t2", "t3"]
ED448_WS = 8 * len(ED448_SLOTS)
P10 = ["r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rcx", "rsi"]


def ed_slot(name):
    return ("rdi", 64 * ED448_SLOTS.index(name))


def sectioned(name):
    k = Kernel(name)
    real_op = k.op

    def op(mn, *args, note=""):
        if mn == "comment" and not args[0].startswith(("Row", "Cross", "Reduction", "Doubling")):
            k.section = args[0]
        return real_op(mn, *args, note=note)
    k.op = op
    return k


def k_ed448_double():
    """(X : Y : Z) = 2 (X : Y : Z), in place: B = (X + Y)^2, C = X^2,
    D = Y^2, E = C + D, H = Z^2, J = E - 2H, X = (B - E) J, Y = E (C - D),
    Z = E J."""
    k = sectioned("ed448_double")
    S = ed_slot
    w, c, t = P10[:7], P10[7], P10[8]
    add448(k, S("t1"), S("x"), S("y"), w, c, t)
    k.op("comment", "B = (X + Y)^2")
    sqr448(k, S("b"), S("t1"), P10)
    k.op("comment", "C = X^2")
    sqr448(k, S("c"), S("x"), P10)
    k.op("comment", "D = Y^2")
    sqr448(k, S("d"), S("y"), P10)
    k.op("comment", "H = Z^2")
    sqr448(k, S("h"), S("z"), P10)
    add448(k, S("e"), S("c"), S("d"), w, c, t)
    add448(k, S("t2"), S("h"), S("h"), w, c, t)
    sub448(k, S("t2"), S("e"), S("t2"), w, c, t)
    sub448(k, S("t3"), S("b"), S("e"), w, c, t)
    k.op("comment", "X = (B - E) J")
    mul448(k, S("x"), S("t3"), S("t2"), P10)
    sub448(k, S("t1"), S("c"), S("d"), w, c, t)
    k.op("comment", "Y = E (C - D)")
    mul448(k, S("y"), S("e"), S("t1"), P10)
    k.op("comment", "Z = E J")
    mul448(k, S("z"), S("e"), S("t2"), P10)
    return k


def k_ed448_add():
    """(X : Y : Z) += (QX : QY : QZ), the point at rsi copied in first:
    A = Z QZ, B = A^2, C = X QX, D = Y QY, E = d C D, F = B - E, G = B + E,
    H = (X + Y)(QX + QY), X = A F (H - C - D), Y = A G (D - C), Z = F G.
    With d = -39081, E' = 39081 C D is -E: F = B + E' and G = B - E'."""
    k = sectioned("ed448_add")
    S = ed_slot
    k.op("comment", "copy the point added into the workspace")
    for ci, name in enumerate(("qx", "qy", "qz")):
        for i in range(7):
            k.op("mov", "rax", Mem("rsi", 64 * ci + 8 * i))
            k.op("mov", M(S(name), i), "rax")
    w, c, t = P10[:7], P10[7], P10[8]
    k.op("comment", "A = Z QZ")
    mul448(k, S("a"), S("z"), S("qz"), P10)
    k.op("comment", "B = A^2")
    sqr448(k, S("b"), S("a"), P10)
    k.op("comment", "C = X QX")
    mul448(k, S("c"), S("x"), S("qx"), P10)
    k.op("comment", "D = Y QY")
    mul448(k, S("d"), S("y"), S("qy"), P10)
    k.op("comment", "C D")
    mul448(k, S("t3"), S("c"), S("d"), P10)
    mul_small_add448(k, S("e"), None, S("t3"), D_ABS, w, P10[7], P10[8], P10[9])
    add448(k, S("f"), S("b"), S("e"), w, c, t)
    sub448(k, S("g"), S("b"), S("e"), w, c, t)
    add448(k, S("t1"), S("x"), S("y"), w, c, t)
    add448(k, S("t2"), S("qx"), S("qy"), w, c, t)
    k.op("comment", "H = (X + Y)(QX + QY)")
    mul448(k, S("h"), S("t1"), S("t2"), P10)
    sub448(k, S("t1"), S("h"), S("c"), w, c, t)
    sub448(k, S("t1"), S("t1"), S("d"), w, c, t)
    k.op("comment", "A F")
    mul448(k, S("t2"), S("a"), S("f"), P10)
    k.op("comment", "X = A F (H - C - D)")
    mul448(k, S("x"), S("t2"), S("t1"), P10)
    sub448(k, S("t1"), S("d"), S("c"), w, c, t)
    k.op("comment", "A G")
    mul448(k, S("t2"), S("a"), S("g"), P10)
    k.op("comment", "Y = A G (D - C)")
    mul448(k, S("y"), S("t2"), S("t1"), P10)
    k.op("comment", "Z = F G")
    mul448(k, S("z"), S("f"), S("g"), P10)
    return k


def ed_double_ref(x, y, z):
    p = P448
    b = (x + y) ** 2 % p
    c = x * x % p
    d = y * y % p
    e = (c + d) % p
    h = z * z % p
    j = (e - 2 * h) % p
    return ((b - e) * j % p, e * (c - d) % p, e * j % p)


def ed_add_ref(x1, y1, z1, x2, y2, z2):
    p = P448
    a = z1 * z2 % p
    b = a * a % p
    c = x1 * x2 % p
    d = y1 * y2 % p
    e = (-D_ABS) * c * d % p
    f = (b - e) % p
    g = (b + e) % p
    h = (x1 + y1) * (x2 + y2) % p
    return (a * f * (h - c - d) % p, a * g * (d - c) % p, f * g % p)


def check_ed448(trials):
    kd, ka = k_ed448_double(), k_ed448_add()
    rng = random.Random("ed448-blocks")
    edges = [0, 1, P448 - 1, P448, P448 + 1, (1 << 448) - 1, (1 << 448) - (1 << 224),
             1 << 224, (1 << 224) - 1, 1 << 447, 1 << 64, (1 << 448) - (1 << 64),
             (1 << 447) - 1]
    for n in range(trials):
        pick = lambda: rng.choice(edges) if rng.random() < 0.3 else rng.randrange(1 << 448)
        acc = [pick() for _ in range(3)]
        q = [pick() for _ in range(3)]
        mem = {("ws", 8 * i): 0x5A5A5A5A5A5A5A5A for i in range(ED448_WS)}
        for name, v in zip(("x", "y", "z"), acc):
            for i, wv in enumerate(words_of(v, 7)):
                mem[("ws", ed_slot(name)[1] + 8 * i)] = wv
        regs = {r: None for r in REGS}
        regs["rdi"] = ("ptr", "ws")
        _, m2 = kd.run(regs, mem, writable={"ws"})
        got = [value_of([m2[("ws", ed_slot(nm)[1] + 8 * i)] for i in range(7)]) for nm in ("x", "y", "z")]
        if [g % P448 for g in got] != list(ed_double_ref(*acc)):
            raise SimError("ed448 double: wrong")
        for ci, v in enumerate(q):
            for i, wv in enumerate(words_of(v, 7)):
                mem[("q", 64 * ci + 8 * i)] = wv
        regs["rsi"] = ("ptr", "q")
        q_before = {kk: vv for kk, vv in mem.items() if kk[0] == "q"}
        _, m3 = ka.run(regs, mem, writable={"ws"})
        got = [value_of([m3[("ws", ed_slot(nm)[1] + 8 * i)] for i in range(7)]) for nm in ("x", "y", "z")]
        if [g % P448 for g in got] != list(ed_add_ref(*acc, *q)):
            raise SimError("ed448 add: wrong")
        if any(m3[kk] != vv for kk, vv in q_before.items()):
            raise SimError("ed448 add: the point added changed")
    return kd, ka


HEADER_ED = '''//! Ed448's group operations, RFC 8032 section 5.2.4's projective doubling
//! and addition, each one block of MULX/ADCX/ADOX assembly over saturated
//! 64-bit words.
//!
//! GENERATED by `scripts/gen_adx_521_448.py`; edit that, not this. The
//! script simulates every instruction, flags included, against the formulas
//! on integers modulo p, on extreme and random inputs, before it writes
//! anything, and writes the proof maps in `scripts/adx_521_448_proof_map/`.
//!
//! The field operations are the ones X448's step is made of
//! (`crate::x448`'s kernels): seven words, any 448-bit value, congruent to
//! the element; products row by row on the two carry chains; 2^448 =
//! 2^224 + 1 folding a carry out of the top back in. Nothing branches and
//! nothing is indexed by data: each block is straight-line, and declares
//! every register it writes. Only general-purpose registers are touched.
//!
//! Every function here executes `MULX` (BMI2) and `ADCX`/`ADOX` (ADX): the
//! caller must have checked `ic_core::cpu::has_bmi2_adx`.

use core::arch::asm;'''


def emit_ed(kd, ka):
    o = [HEADER_ED, ""]
    o.append("/// Words in the workspace: seventeen 64-byte slots, the accumulator `x`,")
    o.append("/// `y`, `z` first, then the copy of the point added, then scratch. Each")
    o.append("/// slot holds seven words.")
    o.append(f"pub(crate) const ED448_WS: usize = {ED448_WS};")
    o.append("")
    for name in ("x", "y", "z"):
        o.append(f"/// The word where the accumulator's `{name}` starts in the workspace.")
        o.append(f"pub(crate) const {name.upper()}: usize = {8 * ED448_SLOTS.index(name)};")
    for kern, fn, args, doc, ins in (
        (kd, "ed448_double", "ws: &mut [u64; ED448_WS]",
         ["`(x : y : z) = 2 (x : y : z)` in place, RFC 8032 section 5.2.4's",
          "doubling: B = (X + Y)^2, C = X^2, D = Y^2, E = C + D, H = Z^2,",
          "J = E - 2H, X = (B - E) J, Y = E (C - D), Z = E J."],
         ['in("rdi") ws.as_mut_ptr(),']),
        (ka, "ed448_add", "ws: &mut [u64; ED448_WS], q: &[u64; 24]",
         ["`(x : y : z) += q` in place, RFC 8032 section 5.2.4's addition, which",
          "is complete. `q` is three coordinates at words 0, 8 and 16, copied",
          "into the workspace first."],
         ['in("rdi") ws.as_mut_ptr(),', 'inout("rsi") q.as_ptr() => _,'])):
        o.append("")
        for d in doc:
            o.append(f"/// {d}")
        o.append("///")
        o.append("/// # Safety")
        o.append("///")
        o.append("/// The CPU must support BMI2 and ADX.")
        o.append("#[inline]")
        o.append(f"pub(crate) unsafe fn {fn}({args}) {{")
        o.append("    // SAFETY: the caller guarantees the instructions exist. Every access is")
        o.append(f"    // to `ws`, a live exclusive borrow of {8 * ED448_WS} bytes, at constant offsets")
        if fn == "ed448_add":
            o.append("    // below that, or reads `q`, a live borrow of 192 bytes, at constant offsets")
            o.append("    // below that; `q` cannot overlap `ws`, which is exclusive. The block")
        else:
            o.append("    // below that. The block")
        o.append("    // writes only the registers it declares, and touches neither the stack")
        o.append("    // nor other memory.")
        o.append("    unsafe {")
        o.append("        asm!(")
        for kind, tt in kern.text():
            if kind == "comment":
                o.append(f"            // {tt}")
            else:
                o.append(f'            "{tt}",')
        for a in ins:
            o.append(f"            {a}")
        wr = written_regs(kern)
        for r in ["rax", "rcx", "rdx", "rsi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]:
            if r == "rsi" and fn == "ed448_add":
                continue
            if r in wr:
                o.append(f'            out("{r}") _,')
        o.append("            options(nostack),")
        o.append("        );")
        o.append("    }")
        o.append("}")
    return "\n".join(o) + "\n"


HEADER521 = '''//! P-521's Jacobian doubling and mixed addition, and the GF(2^521 - 1)
//! multiplication and squaring they are made of, on MULX/ADCX/ADOX over
//! saturated 64-bit words.
//!
//! GENERATED by `scripts/gen_adx_521_448.py`; edit that, not this. The
//! script simulates every instruction, flags included, against the formulas
//! on integers modulo p, on extreme and random inputs, before it writes
//! anything, and writes the proof maps in `scripts/adx_521_448_proof_map/`.
//!
//! A field element is nine words, congruent to the element and below
//! 2^521 + 2^18 between operations. A product or square accepts words below
//! 2^525 and returns them below 2^521 + 2^9: the 521 bits and the bits above
//! them (2^521 = 1) added, then the few bits that carries past 2^521 folded
//! once more. A difference adds 32p = 2^526 - 32 first, so that it cannot go
//! below zero, then folds. Sums and shifts by up to three bits are not
//! reduced: they stay below 2^525 for the product that reads them.
//!
//! Rows, squares, the two carry chains: as `crate::x448`'s kernels. Nothing
//! branches and nothing is indexed by data: every block is straight-line,
//! and declares every register it writes. Only general-purpose registers
//! are touched.
//!
//! [`p521_double`] and [`p521_add_affine`] are what the multiplications
//! run, each one block over a workspace. [`p521_mul`] and [`p521_sqr`] are
//! the field operations on their own, for the tests to hold against the
//! portable field and for the compiled-code gate; with the pointers as well
//! they need fifteen registers, so they push `rbx` and `rbp`.
//!
//! Every function here executes `MULX` (BMI2) and `ADCX`/`ADOX` (ADX): the
//! caller must have checked `ic_core::cpu::has_bmi2_adx`.

use core::arch::asm;'''


def emit_block521(k, fn, doc):
    o = []
    for d in doc:
        o.append(f"/// {d}")
    o.append("///")
    o.append("/// # Safety")
    o.append("///")
    o.append("/// The CPU must support BMI2 and ADX.")
    o.append("#[inline(always)]")
    o.append(f"pub(crate) unsafe fn {fn}(ws: &mut [u64; P521_WS]) {{")
    o.append("    // SAFETY: the caller guarantees the instructions exist. Every access is")
    o.append(f"    // to `ws`, a live exclusive borrow of {8 * P521_WS} bytes, at constant offsets")
    o.append("    // below that; the block writes only the registers it declares, and")
    o.append("    // touches neither the stack nor other memory.")
    o.append("    unsafe {")
    o.append("        asm!(")
    for kind, tt in k.text():
        if kind == "comment":
            o.append(f"            // {tt}")
        else:
            o.append(f'            "{tt}",')
    o.append('            in("rdi") ws.as_mut_ptr(),')
    wr = written_regs(k)
    if "rdi" in wr:
        raise SystemExit(f"{fn}: writes rdi")
    for r in ["rax", "rcx", "rdx", "rsi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]:
        if r in wr:
            o.append(f'            out("{r}") _,')
    o.append("            options(nostack),")
    o.append("        );")
    o.append("    }")
    o.append("}")
    return "\n".join(o)


def rust521(kernels, kd, ka):
    parts = [HEADER521]
    for name, fname, k, binary in kernels:
        if fname == "p521":
            parts.append(emit_fn(name, fname, k, binary))
    c = ["/// Words in the workspace: seventeen nine-word slots, the accumulator `x`,",
         "/// `y`, `z`, the point added `qx`, `qy`, the sum `sx`, `sy`, `sz`, the",
         "/// addition's `h` and `r`, then scratch.",
         f"pub(crate) const P521_WS: usize = {P521_WS};"]
    for nm in ("x", "y", "z", "qx", "qy", "sx", "sy", "sz", "h", "r"):
        c.append("")
        c.append(f"/// The word where `{nm}` starts in the workspace.")
        c.append(f"pub(crate) const {nm.upper()}: usize = {9 * P521_SLOTS.index(nm)};")
    parts.append("\n".join(c))
    parts.append(emit_block521(kd, "p521_double", [
        "`(x, y, z) = 2 (x, y, z)` in place, `dbl-2001-b` with `a = -3`:",
        "delta = Z^2, gamma = Y^2, beta = X gamma, alpha = 3 (X - delta)(X + delta),",
        "X3 = alpha^2 - 8 beta, Z3 = (Y + Z)^2 - gamma - delta,",
        "Y3 = alpha (4 beta - X3) - 8 gamma^2. Coordinates below 2^521 + 2^18,",
        "in and out; the slots past `r` are overwritten."]))
    parts.append(emit_block521(ka, "p521_add_affine", [
        "`(sx, sy, sz) = (x, y, z) + (qx, qy, 1)`, `add-2007-bl` with `Z2 = 1`,",
        "incomplete: z1z1 = Z^2, u2 = qx z1z1, s2 = qy Z z1z1, h = u2 - X,",
        "hh = h^2, i = 4 hh, j = h i, r = 2 (s2 - Y), v = X i,",
        "X3 = r^2 - j - 2v, Y3 = r (v - X3) - 2 Y j, Z3 = (Z + h)^2 - z1z1 - hh.",
        "`h` and `r` are kept, for the cases a caller must treat itself (`h`",
        "congruent to zero). Inputs below 2^521 + 2^18; the sum and `h` below that",
        "too, `r` below twice it. The accumulator and the point added are read",
        "and not written; the slots past `r` are overwritten."]))
    return "\n\n".join(pp.rstrip("\n") for pp in parts) + "\n"


def p521_block_map(name, k):
    m = proof_map(name, "p521", k, False)
    if name == "p521_double":
        m["contract"] = {
            "inputs": ["x", "y", "z"], "input_bound": hex((1 << 521) + (1 << 18)),
            "output": "dbl-2001-b, a = -3, in place: delta = Z^2, gamma = Y^2, beta = X gamma, "
                      "alpha = 3 (X - delta)(X + delta), X3 = alpha^2 - 8 beta, "
                      "Z3 = (Y + Z)^2 - gamma - delta, Y3 = alpha (4 beta - X3) - 8 gamma^2, mod p",
            "output_bound": hex((1 << 521) + (1 << 18)), "output_congruent_only": True}
    else:
        m["contract"] = {
            "inputs": ["x", "y", "z", "qx", "qy"], "input_bound": hex((1 << 521) + (1 << 18)),
            "output": "add-2007-bl, Z2 = 1, into sx, sy, sz, with h and r: z1z1 = Z^2, u2 = qx z1z1, "
                      "s2 = qy Z z1z1, h = u2 - X, hh = h^2, i = 4 hh, j = h i, r = 2 (s2 - Y), "
                      "v = X i, X3 = r^2 - j - 2v, Y3 = r (v - X3) - 2 Y j, "
                      "Z3 = (Z + h)^2 - z1z1 - hh, mod p; x, y, z, qx, qy unchanged",
            "output_bound": hex((1 << 521) + (1 << 18)), "r_bound": hex((1 << 522) + (1 << 19)),
            "output_congruent_only": True}
    m["pointers"] = {"ws": "rdi"}
    m["slots"] = {nm: 72 * i for i, nm in enumerate(P521_SLOTS)}
    return m


def ed_map(name, k):
    m = proof_map(name, "p448", k, name == "ed448_add")
    m["contract"] = {
        "inputs": ["x", "y", "z"] + (["q (rsi): qx, qy, qz at bytes 0, 64, 128"] if name == "ed448_add" else []),
        "input_bound": hex(1 << 448),
        "output": ("RFC 8032 5.2.4 doubling in place: B = (X + Y)^2, C = X^2, D = Y^2, E = C + D, "
                   "H = Z^2, J = E - 2H, X = (B - E) J, Y = E (C - D), Z = E J, mod p"
                   if name == "ed448_double" else
                   "RFC 8032 5.2.4 addition in place, d = -39081: A = Z QZ, B = A^2, C = X QX, "
                   "D = Y QY, E = d C D, F = B - E, G = B + E, H = (X + Y)(QX + QY), "
                   "X = A F (H - C - D), Y = A G (D - C), Z = F G, mod p"),
        "output_bound": hex(1 << 448),
        "output_congruent_only": True,
    }
    m["pointers"] = {"ws": "rdi", **({"q": "rsi"} if name == "ed448_add" else {})}
    m["slots"] = {nm: 64 * i for i, nm in enumerate(ED448_SLOTS)}
    return m


# --------------------------------------------------------------------------
# P-521 in a workspace: nine-word slots. A value is below 2^522 after a
# product, a square or a difference (below 2^521 + 2^18), below 2^523 after
# a sum of two of those, and below 2^525 after a shift by up to three bits:
# all accepted by the product (below 2^525) and the difference (below
# 2^526 - 32).

P32 = 32 * P521   # 2^526 - 32: words -32, -1 x 7, 2^14 - 1


def mul521(k, o, a, b, pool):
    win, free = product_rows(k, 9, a, b, o, pool)
    reduce521(k, o, [win[c] for c in range(9, 18)], free + ["rax", "rdx"])


def sqr521(k, o, a, pool):
    win, free = square_rows(k, 9, a, o, pool)
    reduce521(k, o, [win[c] for c in range(9, 18)], [r for r in free if r != "rax"] + ["rax", "rdx"])


def add521(k, o, a, b, w):
    """o = a + b, not reduced."""
    k.op("comment", f"add: [{o[1]}] = [{a[1]}] + [{b[1]}]")
    for i in range(9):
        k.op("mov", w[i], M(a, i))
    k.op("add", w[0], M(b, 0))
    for i in range(1, 9):
        k.op("adc", w[i], M(b, i))
    for i in range(9):
        k.op("mov", M(o, i), w[i])


def fold521(k, w, t):
    """Fold the bits of the nine words `w` at 2^521 and up into word 0."""
    k.op("mov", t, w[8])
    k.op("shr", t, 9, note="bits 521 and up")
    k.op("and", w[8], 0x1FF)
    k.op("add", w[0], t, note="fold at 2^521 = 1")
    for i in range(1, 9):
        k.op("adc", w[i], 0)


def sub521(k, o, a, b, w, t):
    """o = a - b + 32p, folded at 2^521: below 2^521 + 2^18, for a and b
    below 32p. The difference may borrow; 32p brings it back above zero,
    and the arithmetic is exact modulo 2^576."""
    k.op("comment", f"sub: [{o[1]}] = [{a[1]}] - [{b[1]}]")
    for i in range(9):
        k.op("mov", w[i], M(a, i))
    k.op("sub", w[0], M(b, 0))
    for i in range(1, 9):
        k.op("sbb", w[i], M(b, i))
    k.op("add", w[0], -32, note="+ 32p = 2^526 - 32")
    for i in range(1, 8):
        k.op("adc", w[i], -1)
    k.op("adc", w[8], (1 << 14) - 1)
    fold521(k, w, t)
    for i in range(9):
        k.op("mov", M(o, i), w[i])


def shl521(k, o, a, bits, w):
    """o = a * 2^bits, bits 1 to 3, not reduced."""
    k.op("comment", f"shl: [{o[1]}] = [{a[1]}] * {1 << bits}")
    for i in range(9):
        k.op("mov", w[i], M(a, i))
    for i in range(8, 0, -1):
        k.op("shld", w[i], w[i - 1], bits)
    k.op("shl", w[0], bits)
    for i in range(9):
        k.op("mov", M(o, i), w[i])


def triple521(k, o, a, w):
    """o = 3a, not reduced."""
    k.op("comment", f"triple: [{o[1]}] = 3 [{a[1]}]")
    for i in range(9):
        k.op("mov", w[i], M(a, i))
    k.op("add", w[0], w[0])
    for i in range(1, 9):
        k.op("adc", w[i], w[i])
    k.op("add", w[0], M(a, 0))
    for i in range(1, 9):
        k.op("adc", w[i], M(a, i))
    for i in range(9):
        k.op("mov", M(o, i), w[i])


# One workspace for both blocks: the accumulator, the point added (affine),
# the sum and the addition's h and r, then scratch.
P521_SLOTS = ["x", "y", "z", "qx", "qy", "sx", "sy", "sz", "h", "r",
              "delta", "gamma", "beta", "alpha", "t1", "t2", "t3"]
P521_WS = 9 * len(P521_SLOTS)
P521_DBL_SLOTS = P521_SLOTS


def p521_slot(names, name):
    return ("rdi", 72 * names.index(name))


def k_p521_double():
    """dbl-2001-b, a = -3, in place, as `nist::p521_58::Jac::double_formula`:
    delta = Z^2, gamma = Y^2, beta = X gamma, alpha = 3 (X - delta)(X + delta),
    X3 = alpha^2 - 8 beta, Z3 = (Y + Z)^2 - gamma - delta,
    Y3 = alpha (4 beta - X3) - 8 gamma^2."""
    k = sectioned("p521_double")
    S = lambda n: p521_slot(P521_DBL_SLOTS, n)
    w, t = P10[:9], P10[9]
    k.op("comment", "delta = Z^2")
    sqr521(k, S("delta"), S("z"), P10)
    k.op("comment", "gamma = Y^2")
    sqr521(k, S("gamma"), S("y"), P10)
    k.op("comment", "beta = X gamma")
    mul521(k, S("beta"), S("x"), S("gamma"), P10)
    sub521(k, S("t1"), S("x"), S("delta"), w, t)
    add521(k, S("t2"), S("x"), S("delta"), w)
    k.op("comment", "(X - delta)(X + delta)")
    mul521(k, S("t3"), S("t1"), S("t2"), P10)
    triple521(k, S("alpha"), S("t3"), w)
    add521(k, S("t1"), S("y"), S("z"), w)
    k.op("comment", "(Y + Z)^2")
    sqr521(k, S("t2"), S("t1"), P10)
    sub521(k, S("t2"), S("t2"), S("gamma"), w, t)
    sub521(k, S("z"), S("t2"), S("delta"), w, t)
    k.op("comment", "alpha^2")
    sqr521(k, S("t1"), S("alpha"), P10)
    shl521(k, S("t2"), S("beta"), 3, w)
    sub521(k, S("x"), S("t1"), S("t2"), w, t)
    shl521(k, S("t2"), S("beta"), 2, w)
    sub521(k, S("t2"), S("t2"), S("x"), w, t)
    k.op("comment", "alpha (4 beta - X3)")
    mul521(k, S("t1"), S("alpha"), S("t2"), P10)
    k.op("comment", "gamma^2")
    sqr521(k, S("t3"), S("gamma"), P10)
    shl521(k, S("t3"), S("t3"), 3, w)
    sub521(k, S("y"), S("t1"), S("t3"), w, t)
    return k


def k_p521_add_affine():
    """add-2007-bl with Z2 = 1, as `nist::p521_58::Jac::add_affine_formula`:
    the sum into (sx, sy, sz), h and r kept, the accumulator and the point
    added left as they were. z1z1 = Z^2, u2 = qx z1z1, s2 = qy Z z1z1,
    h = u2 - X, hh = h^2, i = 4 hh, j = h i, r = 2 (s2 - Y), v = X i,
    X3 = r^2 - j - 2v, Y3 = r (v - X3) - 2 Y j, Z3 = (Z + h)^2 - z1z1 - hh."""
    k = sectioned("p521_add_affine")
    S = lambda n: p521_slot(P521_SLOTS, n)
    w, t = P10[:9], P10[9]
    k.op("comment", "z1z1 = Z^2")
    sqr521(k, S("delta"), S("z"), P10)
    k.op("comment", "u2 = qx z1z1")
    mul521(k, S("t1"), S("qx"), S("delta"), P10)
    k.op("comment", "qy Z")
    mul521(k, S("t2"), S("qy"), S("z"), P10)
    k.op("comment", "s2 = qy Z z1z1")
    mul521(k, S("t3"), S("t2"), S("delta"), P10)
    sub521(k, S("h"), S("t1"), S("x"), w, t)
    k.op("comment", "hh = h^2")
    sqr521(k, S("gamma"), S("h"), P10)
    shl521(k, S("beta"), S("gamma"), 2, w)
    k.op("comment", "j = h i")
    mul521(k, S("alpha"), S("h"), S("beta"), P10)
    sub521(k, S("r"), S("t3"), S("y"), w, t)
    shl521(k, S("r"), S("r"), 1, w)
    k.op("comment", "v = X i")
    mul521(k, S("t1"), S("x"), S("beta"), P10)
    k.op("comment", "r^2")
    sqr521(k, S("t2"), S("r"), P10)
    sub521(k, S("t2"), S("t2"), S("alpha"), w, t)
    shl521(k, S("t3"), S("t1"), 1, w)
    sub521(k, S("sx"), S("t2"), S("t3"), w, t)
    sub521(k, S("t2"), S("t1"), S("sx"), w, t)
    k.op("comment", "r (v - X3)")
    mul521(k, S("t3"), S("r"), S("t2"), P10)
    k.op("comment", "Y j")
    mul521(k, S("t2"), S("y"), S("alpha"), P10)
    shl521(k, S("t2"), S("t2"), 1, w)
    sub521(k, S("sy"), S("t3"), S("t2"), w, t)
    add521(k, S("t1"), S("z"), S("h"), w)
    k.op("comment", "(Z + h)^2")
    sqr521(k, S("t2"), S("t1"), P10)
    sub521(k, S("t2"), S("t2"), S("delta"), w, t)
    sub521(k, S("sz"), S("t2"), S("gamma"), w, t)
    return k


def p521_add_affine_ref(x, y, z, qx, qy):
    p = P521
    z1z1 = z * z % p
    u2 = qx * z1z1 % p
    s2 = qy * z * z1z1 % p
    h = (u2 - x) % p
    hh = h * h % p
    i = 4 * hh % p
    j = h * i % p
    r = 2 * (s2 - y) % p
    v = x * i % p
    x3 = (r * r - j - 2 * v) % p
    y3 = (r * (v - x3) - 2 * y * j) % p
    z3 = ((z + h) ** 2 - z1z1 - hh) % p
    return x3, y3, z3, h, r


def check_p521_add_affine(trials):
    k = k_p521_add_affine()
    rng = random.Random("p521-add-affine")
    bound = (1 << 521) + (1 << 18)
    edges = [0, 1, P521 - 1, P521, P521 + 1, (1 << 521) + (1 << 18) - 1, 1 << 520,
             1 << 64, (1 << 521) - (1 << 64)]
    off = lambda nm: p521_slot(P521_SLOTS, nm)[1]
    for _ in range(trials):
        pick = lambda: rng.choice(edges) if rng.random() < 0.3 else rng.randrange(bound)
        canon = lambda: rng.choice([0, 1, P521 - 1]) if rng.random() < 0.2 else rng.randrange(P521)
        v = [pick() for _ in range(3)] + [canon(), canon()]
        mem = {("ws", 8 * i): 0x3C3C3C3C3C3C3C3C for i in range(P521_WS)}
        for name, val in zip(("x", "y", "z", "qx", "qy"), v):
            for i, wv in enumerate(words_of(val, 9)):
                mem[("ws", off(name) + 8 * i)] = wv
        regs = {r: None for r in REGS}
        regs["rdi"] = ("ptr", "ws")
        _, m2 = k.run(regs, mem, writable={"ws"})
        got = {nm: value_of([m2[("ws", off(nm) + 8 * i)] for i in range(9)])
               for nm in ("x", "y", "z", "qx", "qy", "sx", "sy", "sz", "h", "r")}
        want = p521_add_affine_ref(*v)
        if [got[nm] % P521 for nm in ("sx", "sy", "sz", "h", "r")] != list(want):
            raise SimError("p521 add_affine: wrong")
        if [got[nm] for nm in ("x", "y", "z", "qx", "qy")] != v:
            raise SimError("p521 add_affine: an input changed")
        if any(got[nm] >= bound for nm in ("sx", "sy", "sz", "h")) or got["r"] >= 2 * bound:
            raise SimError("p521 add_affine: output bound")
    return k


def p521_double_ref(x, y, z):
    p = P521
    delta = z * z % p
    gamma = y * y % p
    beta = x * gamma % p
    alpha = 3 * (x - delta) * (x + delta) % p
    x3 = (alpha * alpha - 8 * beta) % p
    z3 = ((y + z) ** 2 - gamma - delta) % p
    y3 = (alpha * (4 * beta - x3) - 8 * gamma * gamma) % p
    return x3, y3, z3


def check_p521_double(trials):
    k = k_p521_double()
    rng = random.Random("p521-double")
    edges = [0, 1, P521 - 1, P521, P521 + 1, (1 << 522) - 1, (1 << 521) + (1 << 18), 1 << 520,
             1 << 64, (1 << 521) - (1 << 64)]
    n = len(P521_DBL_SLOTS)
    for _ in range(trials):
        pick = lambda: rng.choice(edges) if rng.random() < 0.3 else rng.randrange((1 << 521) + (1 << 18))
        v = [pick() for _ in range(3)]
        mem = {("ws", 8 * i): 0x3C3C3C3C3C3C3C3C for i in range(9 * n)}
        for name, val in zip(("x", "y", "z"), v):
            for i, wv in enumerate(words_of(val, 9)):
                mem[("ws", p521_slot(P521_DBL_SLOTS, name)[1] + 8 * i)] = wv
        regs = {r: None for r in REGS}
        regs["rdi"] = ("ptr", "ws")
        _, m2 = k.run(regs, mem, writable={"ws"})
        got = [value_of([m2[("ws", p521_slot(P521_DBL_SLOTS, nm)[1] + 8 * i)] for i in range(9)])
               for nm in ("x", "y", "z")]
        if [g % P521 for g in got] != list(p521_double_ref(*v)):
            raise SimError("p521 double: wrong")
        if any(g >= (1 << 521) + (1 << 18) for g in got):
            raise SimError("p521 double: output bound")
    return k

FIELDS = {
    "p448": dict(n=7, p=P448, in_bound=1 << 448, out_bound=1 << 448,
                 fold="2^448 = 2^224 + 1 (mod p)"),
    "p521": dict(n=9, p=P521, in_bound=1 << 525, out_bound=(1 << 521) + (1 << 9),
                 fold="2^521 = 1 (mod p)"),
}

KERNELS = [
    ("p448_mul", "p448", k_p448_mul, True),
    ("p448_sqr", "p448", k_p448_sqr, False),
    ("p521_mul", "p521", k_p521_mul, True),
    ("p521_sqr", "p521", k_p521_sqr, False),
]

REGS = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]


def full(r):
    return {"eax": "rax", "ecx": "rcx", "edx": "rdx", "esi": "rsi"}.get(r, r)


def written_regs(k):
    w = set()
    for mn, a, _ in k.ins:
        if mn in ("comment", "test", "push"):
            continue
        if mn == "pop":
            continue
        dsts = a[:2] if mn == "mulx" else a[:1]
        for d in dsts:
            if isinstance(d, str):
                w.add(full(d))
    return w


def edge_values(f):
    n, p, bound = f["n"], f["p"], f["in_bound"]
    vals = [0, 1, 2, p - 1, p, p + 1, 2 * p - 1, bound - 1, (1 << (64 * n)) - 1 & (bound - 1),
            (1 << 224) - 1, 1 << 224, (1 << 448) - 1, 1 << 447]
    for i in range(n):
        vals.append(((1 << 64) - 1) << (64 * i) & (bound - 1))
    if f["n"] == 9:
        vals += [(1 << 521) - 1, 1 << 521, (1 << 522) - 1, (1 << 521) + (1 << 9),
                 (1 << 524), (1 << 525) - 1 - (1 << 300)]
    out = []
    for v in vals:
        v %= bound
        if v not in out:
            out.append(v)
    return out


def simulate(k, f, binary, a, b):
    n = f["n"]
    regs = {r: None for r in REGS}
    regs["rdi"] = ("ptr", "out")
    regs["rsi"] = ("ptr", "a")
    if binary:
        regs["rcx"] = ("ptr", "b")
    mem = {}
    load(mem, "a", words_of(a, n))
    if binary:
        load(mem, "b", words_of(b, n))
    # `out` starts with garbage: the kernel must write before it reads.
    regs2, mem2 = k.run(regs, mem, writable={"out"})
    for r in ("rbx", "rbp"):
        if regs2.get(r) is not None:
            raise SimError(f"{k.name}: {r} not restored")
    for name in ("a", "b"):
        for i in range(n):
            if (name, 8 * i) in mem and mem2[(name, 8 * i)] != mem[(name, 8 * i)]:
                raise SimError(f"{k.name}: input changed")
    return value_of([mem2[("out", 8 * i)] for i in range(n)])


def check_kernel(name, fname, fn, binary, trials):
    f = FIELDS[fname]
    k = fn()
    p, bound, ob = f["p"], f["in_bound"], f["out_bound"]
    rng = random.Random(f"{name}-seed")
    edges = edge_values(f)
    pairs = [(x, y) for x in edges for y in (edges if binary else [None])]
    for _ in range(trials):
        top = rng.choice([bound, p, 1 << (64 * f["n"] - 64), bound >> 1, 1 << 64])
        x = rng.randrange(min(top, bound))
        y = rng.randrange(min(top, bound)) if binary else None
        pairs.append((x, y))
    for x, y in pairs:
        got = simulate(k, f, binary, x, y if binary else x)
        want = (x * (y if binary else x)) % p
        if got % p != want:
            raise SimError(f"{name}: wrong value for {x:#x} * {y if binary else x:#x}")
        if got >= ob:
            raise SimError(f"{name}: output {got:#x} at or above the bound")
    return k


# --------------------------------------------------------------------------
# Emission.

HEADER448 = '''//! X448's ladder step, and the GF(2^448 - 2^224 - 1) multiplication and
//! squaring it is made of, on MULX/ADCX/ADOX over saturated 64-bit words.
//!
//! GENERATED by `scripts/gen_adx_521_448.py`; edit that, not this. The
//! script simulates every instruction, flags included, against the field
//! arithmetic on integers, on extreme and random inputs, before it writes
//! anything, and writes the proof maps in `scripts/adx_521_448_proof_map/`.
//!
//! A field element is seven words, any 448-bit value, congruent to the
//! element: every operation accepts any seven words and returns seven.
//! 2^448 = 2^224 + 1 folds a carry out of the top back in at word 0 and at
//! word 3 bit 32.
//!
//! A product is row by row, `a * b[i]` for each word of `b`, the low halves
//! of the products on the carry chain (`adcx`) and the high halves on the
//! overflow chain (`adox`). A square makes each cross product once, then
//! doubles them on the carry chain while it adds the squares of the words on
//! the overflow chain. Nothing branches and nothing is indexed by data:
//! every block is straight-line, and declares every register it writes.
//! Only general-purpose registers are touched, so nothing is left in a
//! vector register.
//!
//! [`x448_ladder_step`] is the one the ladder runs: the whole step, its
//! conditional swap, additions, products and squares, in one block over a
//! workspace, so that no value passes through compiler glue between them.
//! [`p448_mul`] and [`p448_sqr`] are the same instructions on their own,
//! for the tests to hold against the portable field and for the
//! compiled-code gate.
//!
//! Every function here executes `MULX` (BMI2) and `ADCX`/`ADOX` (ADX): the
//! caller must have checked `ic_core::cpu::has_bmi2_adx`.

use core::arch::asm;'''



def emit_fn(name, fname, k, binary):
    f = FIELDS[fname]
    n = f["n"]
    pushes = any(mn == "push" for mn, _, _ in k.ins)
    o = []
    if fname == "p448":
        bound_in = "any seven words"
        bound_out = "seven words congruent to the result"
    else:
        bound_in = "each below 2^525"
        bound_out = "nine words below 2^521 + 2^9, congruent to the result"
    what = "a * b" if binary else "a^2"
    o.append(f"/// `out = {what} mod p`, p = {'2^448 - 2^224 - 1' if fname == 'p448' else '2^521 - 1'}: {bound_out}.")
    o.append("///")
    o.append(f"/// Inputs: {bound_in}.")
    o.append("///")
    o.append("/// # Safety")
    o.append("///")
    o.append("/// The CPU must support BMI2 and ADX.")
    o.append("#[cfg(any(test, feature = \"ct-probes\"))]")
    o.append("#[inline]")
    if binary:
        o.append(f"pub(crate) unsafe fn {name}(out: &mut [u64; {n}], a: &[u64; {n}], b: &[u64; {n}]) {{")
    else:
        o.append(f"pub(crate) unsafe fn {name}(out: &mut [u64; {n}], a: &[u64; {n}]) {{")
    reads = "`a` and `b`" if binary else "`a`"
    o.append(f"    // SAFETY: the caller guarantees the instructions exist. The block reads")
    o.append(f"    // the {8 * n} bytes behind {reads} and reads and writes the {8 * n}")
    o.append("    // bytes behind `out`, all live references, `out` exclusive, so it")
    o.append("    // overlaps neither input. It writes only the registers it declares")
    if pushes:
        o.append("    // and `rbx` and `rbp`, which it pushes first and pops last; nothing")
        o.append("    // else touches the stack.")
    else:
        o.append("    // and touches neither the stack nor other memory.")
    o.append("    unsafe {")
    o.append("        asm!(")
    for kind, t in k.text():
        if kind == "comment":
            o.append(f"            // {t}")
        else:
            o.append(f'            "{t}",')
    o.append('            in("rdi") out.as_mut_ptr(),')
    o.append('            inout("rsi") a.as_ptr() => _,')
    if binary:
        o.append('            inout("rcx") b.as_ptr() => _,')
    wr = written_regs(k)
    for r in ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]:
        if r == "rcx" and binary:
            continue
        if r in wr:
            o.append(f'            out("{r}") _,')
    if "rdi" in wr:
        raise SystemExit(f"{name}: writes rdi")
    if not pushes:
        o.append("            options(nostack),")
    o.append("        );")
    o.append("    }")
    o.append("}")
    return "\n".join(o)


def emit_step(k):
    o = []
    o.append("/// Words in X448's workspace: sixteen 64-byte slots, `x1`, `x2`, `z2`,")
    o.append("/// `x3`, `z3`, then scratch. Each slot holds seven words.")
    o.append(f"pub(crate) const X448_WS: usize = {X448_WS};")
    o.append("")
    for name in ("x1", "x2", "z2", "x3", "z3"):
        o.append(f"/// The word where `{name}` starts in the workspace.")
        o.append(f"pub(crate) const {name.upper()}: usize = {8 * X448_SLOTS.index(name)};")
    o.append("")
    o.append("/// One step of RFC 7748's ladder over `ws`: the conditional swap of")
    o.append("/// `(x2, z2)` and `(x3, z3)` where `mask` is all ones (none where it is")
    o.append("/// zero), then the step's formulas, all in one block. Slots hold any seven")
    o.append("/// words, congruent to the coordinate; `x1` is read, not written.")
    o.append("///")
    o.append("/// # Safety")
    o.append("///")
    o.append("/// The CPU must support BMI2 and ADX.")
    o.append("#[inline(always)]")
    o.append(f"pub(crate) unsafe fn x448_ladder_step(ws: &mut [u64; X448_WS], mask: u64) {{")
    o.append(f"    // SAFETY: the caller guarantees the instructions exist. Every access is")
    o.append(f"    // to `ws`, a live exclusive borrow of {8 * X448_WS} bytes, at constant offsets")
    o.append("    // below that; the block writes only the registers it declares, and")
    o.append("    // touches neither the stack nor other memory.")
    o.append("    unsafe {")
    o.append("        asm!(")
    for kind, t in k.text():
        if kind == "comment":
            o.append(f"            // {t}")
        else:
            o.append(f'            "{t}",')
    o.append('            in("rdi") ws.as_mut_ptr(),')
    o.append('            inout("rsi") mask => _,')
    wr = written_regs(k)
    for r in ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]:
        if r in wr:
            o.append(f'            out("{r}") _,')
    o.append("            options(nostack),")
    o.append("        );")
    o.append("    }")
    o.append("}")
    return "\n".join(o) + "\n"


def rust448(kernels, step):
    parts = [HEADER448]
    for name, fname, k, binary in kernels:
        if fname == "p448":
            parts.append(emit_fn(name, fname, k, binary))
    parts.append(emit_step(step))
    return "\n\n".join(p.rstrip("\n") for p in parts) + "\n"


def proof_map(name, fname, k, binary):
    f = FIELDS[fname]
    ins = []
    for idx, (mn, a, note) in enumerate(k.ins):
        if mn == "comment":
            ins.append({"i": idx, "comment": a[0]})
        else:
            e = {"i": idx, "text": f"{mn} " + ", ".join(opnd(x) for x in a)}
            if note:
                e["note"] = note
            ins.append(e)
    m = {
        "about": (f"Proof map of the MULX/ADX kernel `{name}`: the field and its fold, "
                  "the input and output bounds, the pointer registers, every instruction "
                  "with a note of what it computes, every mulx with the words it multiplies "
                  "and the column of the product, and the column each window register holds "
                  "after each row. Generated by scripts/gen_adx_521_448.py for IronProof's "
                  "functional targets; edit that, not this."),
        "kernel": name,
        "field": {"p": hex(f["p"]), "words": f["n"], "radix": "2^64", "fold": f["fold"]},
        "contract": {
            "inputs": ["a", "b"] if binary else ["a"],
            "input_bound": hex(f["in_bound"]),
            "output": "out = a * b mod p" if binary else "out = a^2 mod p",
            "output_bound": hex(f["out_bound"]),
            "output_congruent_only": True,
        },
        "pointers": {"out": "rdi", "a": "rsi", **({"b": "rcx"} if binary else {})},
        "products": [dict({"i": i, "x": x, "y": y, "column": c}, **({"section": sec} if sec else {}))
                     for i, x, y, c, sec in k.products],
        "rows": [{"after": at, "columns": {r: c for r, c in sorted(cols.items())}} for at, cols in k.rows],
        "instructions": ins,
    }
    return m


def step_map(k):
    m = proof_map("x448_ladder_step", "p448", k, True)
    m["about"] = m["about"].replace("kernel `x448_ladder_step`", "kernel `x448_ladder_step` (RFC 7748's ladder step, one block)")
    m["contract"] = {
        "inputs": ["x1", "x2", "z2", "x3", "z3", "mask"],
        "mask": "rsi: all ones to swap (x2, z2) with (x3, z3) first, zero not to",
        "input_bound": hex(1 << 448),
        "output": ("with (x2, z2, x3, z3) swapped under the mask: A = x2 + z2, AA = A^2, "
                   "B = x2 - z2, BB = B^2, E = AA - BB, C = x3 + z3, D = x3 - z3, DA = D A, "
                   "CB = C B; x3 = (DA + CB)^2, z3 = x1 (DA - CB)^2, x2 = AA BB, "
                   f"z2 = E (AA + {A24} E), all mod p; x1 unchanged"),
        "output_bound": hex(1 << 448),
        "output_congruent_only": True,
    }
    m["pointers"] = {"ws": "rdi"}
    m["slots"] = {name: 64 * i for i, name in enumerate(X448_SLOTS)}
    return m


def map_text(m):
    # One instruction per line, so diffs of the map read like diffs of code.
    head = {kk: v for kk, v in m.items() if kk not in ("instructions", "products", "rows")}
    lines = ["{"]
    for kk, v in head.items():
        lines.append(f"{json.dumps(kk)}: {json.dumps(v, sort_keys=True)},")
    for key in ("products", "rows", "instructions"):
        lines.append(f"{json.dumps(key)}: [")
        items = m[key]
        for j, it in enumerate(items):
            sep = "," if j + 1 < len(items) else ""
            lines.append(f"  {json.dumps(it, sort_keys=True)}{sep}")
        lines.append("]," if key != "instructions" else "]")
    lines.append("}")
    return "\n".join(lines) + "\n"


def main():
    check_only = "--check" in sys.argv
    trials = 300
    built = []
    for name, fname, fn, binary in KERNELS:
        k = check_kernel(name, fname, fn, binary, trials)
        nmul = len(k.products)
        nins = sum(1 for mn, _, _ in k.ins if mn != "comment")
        print(f"{name}: {nins} instructions, {nmul} mulx; simulated and checked")
        built.append((name, fname, k, binary))
    step = check_x448_step(400)
    print(f"x448_ladder_step: {sum(1 for mn, _, _ in step.ins if mn != 'comment')} instructions, "
          f"{len(step.products)} mulx; simulated and checked")
    files = {RUST448: rust448(built, step)}
    for name, fname, k, binary in built:
        if fname == "p448":
            files[os.path.join(MAPS, f"{name}.json")] = map_text(proof_map(name, fname, k, binary))
    files[os.path.join(MAPS, "x448_ladder_step.json")] = map_text(step_map(step))
    kd, ka = check_ed448(300)
    for kern in (kd, ka):
        print(f"{kern.name}: {sum(1 for mn, _, _ in kern.ins if mn != 'comment')} instructions, "
              f"{len(kern.products)} mulx; simulated and checked")
        files[os.path.join(MAPS, f"{kern.name}.json")] = map_text(ed_map(kern.name, kern))
    files[RUSTED] = emit_ed(kd, ka)
    kp, kq = check_p521_double(300), check_p521_add_affine(300)
    for kern in (kp, kq):
        print(f"{kern.name}: {sum(1 for mn, _, _ in kern.ins if mn != 'comment')} instructions, "
              f"{len(kern.products)} mulx; simulated and checked")
    # P-521's blocks are simulated and checked, and not written: see
    # P521_WRITTEN.
    if P521_WRITTEN:
        for kern in (kp, kq):
            files[os.path.join(MAPS, f"{kern.name}.json")] = map_text(p521_block_map(kern.name, kern))
        for name, fname, k, binary in built:
            if fname == "p521":
                files[os.path.join(MAPS, f"{name}.json")] = map_text(proof_map(name, fname, k, binary))
        files[RUST521] = rust521(built, kp, kq)
    if check_only:
        bad = [path for path, text in files.items()
               if not os.path.exists(path) or open(path, encoding="utf-8").read() != text]
        if bad:
            print("differs from what the script writes:", *bad, sep="\n  ")
            sys.exit(1)
        print("committed files match")
        return
    for path, text in files.items():
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)


if __name__ == "__main__":
    main()
