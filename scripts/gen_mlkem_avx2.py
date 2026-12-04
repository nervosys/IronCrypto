#!/usr/bin/env python3
"""Generate crates/ic-mlkem/src/avx2_kernels.rs: ML-KEM's AVX2 routines that
see secrets -- the number-theoretic transform, its inverse, base
multiplication, compression, twelve-bit decoding, `SamplePolyCBD_2`,
normalisation, conversion to Montgomery form, addition and Barrett reduction
-- sixteen 16-bit coefficients to a `ymm` register, each kernel one `asm!`
block.

    python scripts/gen_mlkem_avx2.py crates/ic-mlkem/src/avx2_kernels.rs
    python scripts/gen_mlkem_avx2.py --check      # simulate, write nothing, and
                                                  # compare the committed files

# Why assembly

The routines were AVX2 intrinsics. LLVM moved, spilled and zeroed their values
with whatever instruction it liked, `vmovaps` and `vxorps` among them, which
Intel's list of data-operand-independent timing instructions does not name;
and a functional proof needs a map from every emitted instruction to the
formula it computes, which compiled intrinsics do not come with. Here every
kernel is one block of integer-domain AVX2 instructions, values cross between
blocks only through memory the caller provides, and the map is written beside
it. This is `gen_mldsa_avx2.py`'s method, on 16-bit lanes; the scheduler,
register allocator, emitter and simulator are `gen_nist_ifma.py`'s, extended
there, in one block, with the AVX2 instructions on 16-bit and 8-bit lanes
this needs (`W16_LAT`), in a way that leaves the older generators' output
unchanged (their `--check` says so).

`vpmullw`, `vpmulhw` and `vpmulld` are on Intel's MXCSR Configuration
Dependent Timing list. The kernels do not deal with that: every ML-KEM
operation that reaches them holds `ic_core::mcdt::Guard` and
`ic_core::vregs::Wipe` (`crate::scheme::mcdt_and_wipe`), outside the
assembly, as it did around the intrinsics.

# What this does

Each kernel below is the formula `avx2.rs` computed with intrinsics, written
once against an abstract backend, operation for operation in the same order:

- On `GraphBackend` it builds a graph of single-register instructions. Every
  value is bounded lane by lane by interval arithmetic, from the bounds the
  kernel's inputs are promised (`KERNELS`). A 16-bit addition or subtraction
  that the scalar code makes, whose result could leave the signed 16-bit
  range, is refused: nothing is written. Three results are bounded by
  enumeration instead, every input value in the lane's interval run through
  the exact operation: Barrett reduction, the masked addition of `q` to a
  negative value (`normalize`) and the twelve-bit field's reduction
  (`decode12`). In those the subtraction or addition is allowed to wrap
  inside the instruction, and the enumeration checks, value by value, that
  the true integer result fits in 16 bits, so that the wrapped one is it. The
  graph is scheduled in the order the formula builds it, given `ymm0`-`ymm15`
  and emitted.
- On `ExactBackend` it is evaluated with the portable code's integer
  semantics: `montgomery_reduce`, `barrett_reduce`, `compress`, `reduce_12`
  and `cbd2` exactly as `crate::poly`, `crate::encode` and `crate::sample`
  have them, sums wrapping as the instructions wrap.
- On `ModBackend` it is evaluated on integers modulo q, a Montgomery product
  being `a b 2^-16 mod q`, Barrett reduction the identity; compression is
  FIPS 203's `Compress_d`, `round(2^d x / q) mod 2^d`, computed by rational
  rounding rather than by the estimate the code uses: what the formula means.

The emitted instructions are run in `gen_nist_ifma.Sim` on random and extreme
inputs (every lane at the bound, at its negative, alternating, zero, random
inside the bound; for the bit-exactness comparison, values past every bound,
where the sums wrap). Every output must equal `ExactBackend`'s bit for bit,
equal `ModBackend`'s modulo q (exactly, for compression), and lie inside the
bound the graph computed for it. Then every routine is run whole, kernel call
by kernel call as `avx2.rs` makes them, and compared bit for bit with an
independent transcription of the portable loops: the transforms on extreme
and random polynomials; base multiplication accumulated four times; Barrett
reduction, normalisation and conversion to Montgomery form at every one of the
65536 16-bit values; compression at every `x` in `[0, q)` for each width, so
at every rounding boundary; decoding at every twelve-bit field value; and
`cbd2` on extreme and random bytes. Nothing is written unless all of it
agrees.

# The arithmetic

Montgomery multiplication by a constant `z` is `t = low16(a zq)` with
`zq = low16(z q^-1)`, then `high16(a z) - high16(t q)`: `vpmullw`, `vpmulhw`
twice and `vpsubw`. The low halves of `a z` and `t q` are equal by
construction, so that difference is exactly the scalar `(a z - t q) >> 16`.
Of two variables, `t = low16(low16(a b) q^-1)`: one more `vpmullw`. Barrett
reduction is `a - t q` with `t = (high16(a v) + 2^9) >> 10`, `v = 20158`, by
the identity `floor((x + 2^25) / 2^26) = floor((floor(x / 2^16) + 2^9) /
2^10)`; `t q` may wrap in 16 bits (`t` reaches 10 near `i16::MAX`) and so may
the subtraction, but the result always fits, which the enumeration checks.

# Layout and calls

As `avx2.rs` documents. The forward transform's first three layers pair
whole registers 128, 64 and 32 coefficients apart: `ntt_top` runs them on
one group of eight registers `i, i + 2, .., i + 14`, called for `i = 0, 1`.
`ntt_bottom` runs the rest on the whole polynomial, eight register pairs in
turn: the layer pairing coefficients 16 apart, then the three inside a
register pair, the pair's coefficients shuffled so that partners line up
across the two registers -- 128-bit halves exchanged, 64-bit words
interleaved, 32-bit words -- and shuffled back, then Barrett reduction. The
inverse is the same in reverse, `inv_ntt_bottom` then `inv_ntt_top` on each
group, with the scaling. The other kernels are one call over the whole
polynomial, compression one kernel per width ML-KEM uses (1, 4, 5, 10, 11).
Every zeta, per-lane or broadcast, and every other constant is in one
constant table; no kernel indexes memory by anything but a constant offset
from a pointer. The loops over the two groups are in Rust: each `asm!` block
is straight-line, and one proof of it covers every call.

# The proof maps

`scripts/mlkem_avx2_proof_map/<kernel>.json` is, per kernel, what IronProof's
functional targets need: the scheduled graph; what each node means (tags
below); the instruction and register that define each node; every
multiplication (`vpmulhw`, `vpmullw`, `vpmulld`) with the nodes it
multiplies (`muls`); the input and output vectors with the coefficient (or
byte) each lane holds and, per lane, the bounds assumed (inputs: the
kernel's preconditions) and proved (outputs: its postconditions); and the
constant table and text. The functional claim for a Barrett or Montgomery
step holds only inside those bounds. Tags: `M<n>.a` is the operand of
Montgomery multiplication `n`, `.b` the other operand of a product of two
variables or `.z`, `.zq` the constant and its companion, `.lo` the low
product of two variables (or `.aq` the shared `Q<n>.aq = low16(a q^-1)`,
whose product with `.b` is then `.t`), `.t` the quotient `t`, `.h` the high product,
`.tq` `high16(t q)` and `.r` the result; `R<n>.a`, `.h`, `.s`, `.t`, `.tq`,
`.r` the same for Barrett reduction `n` (`.s = .h + 2^9`, `.t = .s >> 10`,
`.tq = low16(t q)`); `B<n>.x`, `.y`, `.s`, `.d` a butterfly's inputs and
outputs (`s = x + r`, `d = x - r` forward with `r = M.r` of `y`;
`s = R.r` of `x + y`, `d = M.r` of `y - x` inverse); `S<n>.i<k>`, `.o<k>` the
inputs and outputs of a register-pair shuffle; `P<n>.*` base
multiplication's pair products; `A<n>.s` an accumulation's sum; `N<n>.*`
normalisation's correction; `C<n>.*` a compression; `D<n>.*` a twelve-bit
decode; `E<n>.*` a `cbd2` block. `--check` fails if the Rust file or a map
differs from what this would write.
"""

import json
import os
import random
import re
import sys
import textwrap

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_nist_ifma as G  # noqa: E402

M16 = (1 << 16) - 1
M32 = G.M32
NW = 16  # 16-bit lanes per register
N = 256
Q = 3329
I16 = (-(1 << 15), (1 << 15) - 1)
I32 = (-(1 << 31), (1 << 31) - 1)
s32 = G.s32


def s16(x):
    x &= M16
    return x - (1 << 16) if x >> 15 else x


# q^-1 mod 2^16, as `poly::montgomery_reduce` has it (`Q_INV`, -3327).
QINV = s16(pow(Q, -1, 1 << 16))
assert QINV == -3327
# floor(2^26 / q), `barrett_reduce`'s `V`.
BV = (1 << 26) // Q
assert BV == 20158
# 2^32 / 128 mod q: the inverse transform's scaling 2^-7, times 2^16 for the
# Montgomery product to remove and 2^16 more that `basemul` left out
# (`poly` calls it "2^16 * 2^-7 mod q, the Montgomery-form scaling").
INV_SCALE = 1441
assert INV_SCALE == (pow(2, 32, Q) * pow(128, -1, Q)) % Q
# 2^32 mod q, `montgomery_form_portable`'s `R2`.
R2 = 1353
assert R2 == pow(2, 32, Q)
RINV = pow(2, -16, Q)
COMPRESS_WIDTHS = (1, 4, 5, 10, 11)


def compute_zetas():
    """`poly::ZETAS`: 17^bitrev7(i) 2^16 mod q, in [0, q)."""
    out = []
    for i in range(128):
        rev = int(f"{i:07b}"[::-1], 2)
        out.append(pow(17, rev, Q) * (1 << 16) % Q)
    return out


ZETAS = compute_zetas()
assert ZETAS[0] == (1 << 16) % Q and pow(17, 128, Q) != 1 and pow(17, 256, Q) == 1


def qinv_of(z):
    return s16(z * QINV)


def montgomery_reduce(a):
    """`poly::montgomery_reduce`, for `a` the product of two i16s."""
    t = s16(s16(a) * QINV)
    return s16((a - t * Q) >> 16)


def barrett_reduce(a):
    """`poly::barrett_reduce`, for any i16 `a`."""
    t = (BV * a + (1 << 25)) >> 26
    return s16(a - t * Q)


def compress_scalar(x, d):
    """`encode::compress(x, d)`, its `u32` sums wrapping as the
    instructions' do (inside `[0, q)` nothing wraps)."""
    t = (((x & M32) << d) + Q // 2) & M32
    e = (((t >> 8) * 40318) & M32) >> 19
    r = (t - e * Q) & M32
    e = (e + ((((Q - 1) - r) & M32) >> 31)) & M32
    return e & ((1 << d) - 1)


def compress_fips(x, d):
    """FIPS 203 `Compress_d(x) = round(2^d x / q) mod 2^d`, by rational
    rounding, for `x` in `[0, q)`."""
    return ((2 ** (d + 1) * x + Q) // (2 * Q)) % (1 << d)


def reduce_12(x):
    """`encode::reduce_12`."""
    r = s16((x & 0x0FFF) - Q)
    return s16(r + ((r >> 15) & Q))


def cbd2_scalar(w):
    """`sample::cbd2`: eight coefficients from a 32-bit word."""
    d = (w & 0x55555555) + ((w >> 1) & 0x55555555)
    return [((d >> (4 * k)) & 3) - ((d >> (4 * k + 2)) & 3) for k in range(8)]


# ---------------------------------------------------------------------------
# The per-lane zeta tables, as `avx2.rs`'s `const fn`s laid them out
# ---------------------------------------------------------------------------


def layer(base, step, per):
    """`layer8`, `layer4`, `layer2`: register pair `p`'s zetas, lane `l`
    taking `ZETAS[base + step (16 p / per + l / per)]`, `per` lanes a zeta
    (8, 4 or 2)."""
    out = []
    for p in range(8):
        out.append([ZETAS[base + step * ((16 // per) * p + l // per)] for l in range(NW)])
    return out


NTT_8, NTT_4, NTT_2 = layer(16, 1, 8), layer(32, 1, 4), layer(64, 1, 2)
INV_2, INV_4, INV_8 = layer(127, -1, 2), layer(63, -1, 4), layer(31, -1, 8)


def basemul_zetas():
    """Register `v`'s base-multiplication zetas: the pair at coefficient
    `4i` takes `zeta(64 + i)`, the pair at `4i + 2` its negation, in the
    even lanes; zero in the odd."""
    out = []
    for v in range(16):
        row = []
        for l in range(NW):
            i = 4 * v + l // 4
            row.append({0: ZETAS[64 + i], 2: -ZETAS[64 + i]}.get(l % 4, 0))
        out.append(row)
    return out


BASEMUL = basemul_zetas()
# `pshufb` pattern spreading 24 bytes (bytes 0..16 low, 8..24 high) into
# sixteen words each holding a twelve-bit candidate: `avx2.rs`'s `SPREAD`.
SPREAD = [0, 1, 1, 2, 3, 4, 4, 5, 6, 7, 7, 8, 9, 10, 10, 11,
          4, 5, 5, 6, 7, 8, 8, 9, 10, 11, 11, 12, 13, 14, 14, 15]


# ---------------------------------------------------------------------------
# Intervals at a lane width
# ---------------------------------------------------------------------------
#
# A node's bounds are `(w, ivs)`: `w` the lane width in bits (8, 16 or 32)
# and one interval per lane. An interval is of the integer whose bit pattern
# the lane holds, modulo 2^w, so it lies in [-2^(w-1), 2^w - 1]; a lane read
# as signed or unsigned is converted where the interval allows it, and is
# otherwise the whole range.


def full(w):
    return (-(1 << (w - 1)), (1 << (w - 1)) - 1)


def sgn(iv, w):
    lo, hi = iv
    h, m = 1 << (w - 1), 1 << w
    if hi < h:
        return iv
    if lo >= h:
        return (lo - m, hi - m)
    return full(w)


def uns(iv, w):
    lo, hi = iv
    m = 1 << w
    if lo >= 0:
        return iv
    if hi < 0:
        return (lo + m, hi + m)
    return (0, m - 1)


def fits(iv, w):
    return -(1 << (w - 1)) <= iv[0] <= iv[1] <= (1 << (w - 1)) - 1


def ivs_at(n, w):
    """`n`'s lanes as lanes of width `w`."""
    nw, ivs = n.bounds
    if nw == w:
        return list(ivs)
    out = []
    if nw > w:
        k = nw // w
        for iv in ivs:
            u = uns(iv, nw)
            if u[1] < (1 << w):
                out += [u] + [(0, 0)] * (k - 1)
            else:
                out += [(0, (1 << w) - 1)] * k
        return out
    k = w // nw
    for i in range(0, len(ivs), k):
        us = [uns(iv, nw) for iv in ivs[i:i + k]]
        out.append((sum(u[0] << (nw * j) for j, u in enumerate(us)),
                    sum(u[1] << (nw * j) for j, u in enumerate(us))))
    return out


_ENUM = {}


def enum_bound(name, fn, iv):
    """The exact range of `fn` over every value in `iv`; `fn` raises if any
    value's true result leaves 16 bits."""
    key = (name, iv)
    if key not in _ENUM:
        rs = [fn(v) for v in range(iv[0], iv[1] + 1)]
        _ENUM[key] = (min(rs), max(rs))
    return _ENUM[key]


def barrett_true(v):
    h = (v * BV) >> 16
    t = (h + 512) >> 10
    r = v - t * Q
    assert fits((r, r), 16), f"Barrett of {v}: {r} leaves 16 bits"
    assert r == barrett_reduce(v), v
    return r


def addq_true(v):
    r = v + ((v >> 15) & Q)
    assert fits((r, r), 16), v
    return r


def reduce12_true(v):
    r = v - Q
    r = r + ((r >> 15) & Q)
    assert fits((r, r), 16), v
    assert r == reduce_12(v), v
    return r


# ---------------------------------------------------------------------------
# Backends
# ---------------------------------------------------------------------------


class GraphBackend:
    """Vectors as graph nodes, bounded lane by lane."""

    def __init__(self, g, spec):
        self.g = g
        self.spec = spec
        self.cv = {}
        self.tags = {}
        self.counts = {}
        self.inputs = []  # (base, off, node, bytes read)

    # -- naming, for the proof maps; the graph is the same without it
    def tag(self, n, t):
        self.tags.setdefault(n.id, []).append(t)

    def next(self, k):
        n = self.counts.get(k, 0)
        self.counts[k] = n + 1
        return n

    def _new(self, op, args, w, ivs, imm=None):
        return self.g._new(op, args, imm=imm, bounds=(w, ivs))

    # -- constants
    def _cvec(self, w, lanes):
        key = (w,) + tuple(lanes)
        if key not in self.cv:
            words = tuple(G.s64(x) for x in pack(w, lanes))
            self.cv[key] = self.g._new("cvec", [], imm=words, bounds=(w, [(x, x) for x in lanes]))
        return self.cv[key]

    def c16(self, lanes):
        return self._cvec(16, [s16(x) for x in lanes])

    def c32(self, lanes):
        return self._cvec(32, [s32(x) for x in lanes])

    def c8(self, lanes):
        return self._cvec(8, lanes)

    def creg(self, c):
        """A constant held in a register, loaded once per kernel."""
        key = ("reg", c.id)
        if key not in self.cv:
            self.cv[key] = self.g._new("ldc", [c], bounds=c.bounds)
        return self.cv[key]

    def q16(self):
        return self.creg(self.c16([Q] * NW))

    # -- instructions, with their bounds
    def add16(self, a, b, check=True):
        ivs = []
        for x, y in zip(ivs_at(a, 16), ivs_at(b, 16)):
            x, y = sgn(x, 16), sgn(y, 16)
            iv = (x[0] + y[0], x[1] + y[1])
            if check and not fits(iv, 16):
                raise AssertionError(f"vpaddw: {iv} leaves the signed 16-bit range")
            ivs.append(iv if fits(iv, 16) else full(16))
        return self._new("add16", [a, b], 16, ivs)

    def sub16(self, a, b, check=True):
        ivs = []
        for x, y in zip(ivs_at(a, 16), ivs_at(b, 16)):
            x, y = sgn(x, 16), sgn(y, 16)
            iv = (x[0] - y[1], x[1] - y[0])
            if check and not fits(iv, 16):
                raise AssertionError(f"vpsubw: {iv} leaves the signed 16-bit range")
            ivs.append(iv if fits(iv, 16) else full(16))
        return self._new("sub16", [a, b], 16, ivs)

    @staticmethod
    def _prod(x, y):
        ps = [x[0] * y[0], x[0] * y[1], x[1] * y[0], x[1] * y[1]]
        return min(ps), max(ps)

    def mulhw(self, a, b):
        ivs = []
        for x, y in zip(ivs_at(a, 16), ivs_at(b, 16)):
            lo, hi = self._prod(sgn(x, 16), sgn(y, 16))
            ivs.append((lo >> 16, hi >> 16))
        return self._new("mulhw", [a, b], 16, ivs)

    def mullw(self, a, b):
        ivs = []
        for x, y in zip(ivs_at(a, 16), ivs_at(b, 16)):
            iv = self._prod(sgn(x, 16), sgn(y, 16))
            ivs.append(iv if fits(iv, 16) else full(16))
        return self._new("mullw", [a, b], 16, ivs)

    def sraw(self, a, k):
        ivs = [(sgn(x, 16)[0] >> k, sgn(x, 16)[1] >> k) for x in ivs_at(a, 16)]
        return self._new("sraw", [a], 16, ivs, imm=k)

    def srlw(self, a, k):
        ivs = [(uns(x, 16)[0] >> k, uns(x, 16)[1] >> k) for x in ivs_at(a, 16)]
        return self._new("srlw", [a], 16, ivs, imm=k)

    def blendw(self, a, b, imm):
        x, y = ivs_at(a, 16), ivs_at(b, 16)
        return self._new("blendw", [a, b], 16, [y[i] if imm >> (i % 8) & 1 else x[i] for i in range(NW)],
                         imm=imm)

    def shift32(self, op, a, k):
        """`vpslld`/`vpsrld` by `k`: on 16-bit data by 16 a move of lanes,
        on 32-bit data a shift of values."""
        if a.bounds[0] == 16 and k == 16:
            x = a.bounds[1]
            if op == "slld":
                ivs = [(0, 0) if i % 2 == 0 else x[i - 1] for i in range(NW)]
            else:
                ivs = [x[i + 1] if i % 2 == 0 else (0, 0) for i in range(NW)]
            return self._new(op, [a], 16, ivs, imm=k)
        ivs = []
        for x in ivs_at(a, 32):
            if op == "slld":
                s = sgn(x, 32)
                iv = (s[0] << k, s[1] << k)
                ivs.append(iv if fits(iv, 32) else full(32))
            else:
                u = uns(x, 32)
                ivs.append((u[0] >> k, u[1] >> k))
        return self._new(op, [a], 32, ivs, imm=k)

    def shift64(self, op, a, k):
        """`vpsllq`/`vpsrlq` by 32 on 16-bit data: a move of lane pairs."""
        assert k == 32 and a.bounds[0] == 16
        x = a.bounds[1]
        ivs = []
        for u in range(4):
            w = x[4 * u:4 * u + 4]
            ivs += [(0, 0), (0, 0), w[0], w[1]] if op == "sllq" else [w[2], w[3], (0, 0), (0, 0)]
        return self._new(op, [a], 16, ivs, imm=k)

    def shuffle(self, op, a, b, imm=None):
        """A move of 32-bit units of 16-bit data (`G.AVX2_SHUFFLES`)."""
        if op == "perm2i128":
            assert imm in (0x20, 0x31)
        x, y = ivs_at(a, 16), ivs_at(b, 16)
        px = [tuple(x[2 * i:2 * i + 2]) for i in range(8)]
        py = [tuple(y[2 * i:2 * i + 2]) for i in range(8)]
        r = G.AVX2_SHUFFLES[op](px, py, imm)
        return self._new(op, [a, b], 16, [iv for pair in r for iv in pair], imm=imm)

    def vpermq(self, a, imm):
        x = ivs_at(a, 16)
        ivs = []
        for l in range(4):
            s = (imm >> (2 * l)) & 3
            ivs += x[4 * s:4 * s + 4]
        return self._new("perm", [a], 16, ivs, imm=imm)

    def pand(self, a, b):
        consts = [n for n in (a, b) if n.op == "cvec"]
        w = consts[0].bounds[0] if consts else a.bounds[0]
        x, y = ivs_at(a, w), ivs_at(b, w)
        ivs = [(0, min(uns(p, w)[1], uns(q, w)[1])) for p, q in zip(x, y)]
        return self._new("pand", [a, b], w, ivs)

    def por(self, a, b):
        w = a.bounds[0]
        x, y = ivs_at(a, w), ivs_at(b, w)
        ivs = [q if p == (0, 0) else p if q == (0, 0) else (0, (1 << w) - 1) for p, q in zip(x, y)]
        return self._new("por", [a, b], w, ivs)

    def bytes2(self, op, a, b):
        x, y = ivs_at(a, 8), ivs_at(b, 8)
        ivs = []
        for p, q in zip(x, y):
            iv = (p[0] + q[0], p[1] + q[1]) if op == "add8" else (p[0] - q[1], p[1] - q[0])
            if not (fits(iv, 8) or 0 <= iv[0] <= iv[1] <= 255):
                raise AssertionError(f"{op}: {iv} leaves the byte")
            ivs.append(iv)
        return self._new(op, [a, b], 8, ivs)

    def unpck8(self, op, a, b):
        x, y = ivs_at(a, 8), ivs_at(b, 8)
        ivs = []
        for h in (0, 16):
            base = h + (8 if op == "unpckh8" else 0)
            for k in range(8):
                ivs += [x[base + k], y[base + k]]
        return self._new(op, [a, b], 8, ivs)

    def shufb(self, a, c):
        assert c.op == "cvec"
        x = ivs_at(a, 8)
        ctl = [v & 255 for v in unpack(8, [w & G.M64 for w in c.imm])]
        ivs = []
        for h in (0, 16):
            ivs += [(0, 0) if k & 0x80 else x[h + (k & 15)] for k in ctl[h:h + 16]]
        return self._new("shufb", [a, c], 8, ivs)

    def mulld(self, a, b):
        ivs = []
        for x, y in zip(ivs_at(a, 32), ivs_at(b, 32)):
            iv = self._prod(sgn(x, 32), sgn(y, 32))
            ivs.append(iv if fits(iv, 32) else full(32))
        return self._new("mulld", [a, b], 32, ivs)

    def add32(self, a, b):
        ivs = []
        for x, y in zip(ivs_at(a, 32), ivs_at(b, 32)):
            x, y = sgn(x, 32), sgn(y, 32)
            iv = (x[0] + y[0], x[1] + y[1])
            if not fits(iv, 32):
                raise AssertionError(f"vpaddd: {iv} leaves the signed 32-bit range")
            ivs.append(iv)
        return self._new("add32", [a, b], 32, ivs)

    def sub32(self, a, b):
        ivs = []
        for x, y in zip(ivs_at(a, 32), ivs_at(b, 32)):
            x, y = sgn(x, 32), sgn(y, 32)
            iv = (x[0] - y[1], x[1] - y[0])
            if not fits(iv, 32):
                raise AssertionError(f"vpsubd: {iv} leaves the signed 32-bit range")
            ivs.append(iv)
        return self._new("sub32", [a, b], 32, ivs)

    def packusdw(self, a, b):
        x, y = ivs_at(a, 32), ivs_at(b, 32)

        def sat(iv):
            s = sgn(iv, 32)
            return (min(max(s[0], 0), M16), min(max(s[1], 0), M16))

        ivs = []
        for h in (0, 4):
            ivs += [sat(v) for v in x[h:h + 4]] + [sat(v) for v in y[h:h + 4]]
        return self._new("packusdw", [a, b], 16, ivs)

    # -- the formula's operations
    def _spec_iv(self, base):
        iv = self.spec["in"][base]
        assert iv != "bytes"
        return iv

    def inp(self, base, off):
        ivs = [self._spec_iv(base)] * NW
        if base in self.spec["inplace"]:
            n = self._new("ld", [], 16, ivs, imm=(base, off))
        else:
            n = self.g.load(base, off, (16, ivs))
        self.inputs.append((base, off, n, 32))
        return n

    def out(self, base, off, v):
        assert v.bounds[0] == 16
        self.g.output(base, off, v)

    def fqmul_z(self, a, zl):
        n = self.next("M")
        z, zq = self.c16(zl), self.c16([qinv_of(x) for x in zl])
        t = self.mullw(a, zq)
        h = self.mulhw(a, z)
        u = self.mulhw(t, self.q16())
        r = self.sub16(h, u)
        for x, s in ((a, "a"), (z, "z"), (zq, "zq"), (t, "t"), (h, "h"), (u, "tq"), (r, "r")):
            self.tag(x, f"M{n}.{s}")
        return r

    def qinv(self, a):
        """`a q^-1 mod 2^16`: the low half of Montgomery's quotient, shared
        by every product with `a` (`mullw` is a product modulo `2^16`, so
        `(a q^-1) b = (a b) q^-1` there)."""
        n = self.next("Q")
        r = self.mullw(a, self.c16([QINV] * NW))
        self.tag(r, f"Q{n}.aq")
        return r

    def fqmul_by(self, a, aq, b):
        """`fqmul(a, b)`, its quotient from `qinv(a)`."""
        n = self.next("M")
        t = self.mullw(aq, b)
        h = self.mulhw(a, b)
        u = self.mulhw(t, self.q16())
        r = self.sub16(h, u)
        for x, s in ((a, "a"), (aq, "aq"), (b, "b"), (t, "t"), (h, "h"), (u, "tq"), (r, "r")):
            self.tag(x, f"M{n}.{s}")
        return r

    def fqmul(self, a, b):
        n = self.next("M")
        lo = self.mullw(a, b)
        h = self.mulhw(a, b)
        t = self.mullw(lo, self.c16([QINV] * NW))
        u = self.mulhw(t, self.q16())
        r = self.sub16(h, u)
        for x, s in ((a, "a"), (b, "b"), (lo, "lo"), (t, "t"), (h, "h"), (u, "tq"), (r, "r")):
            self.tag(x, f"M{n}.{s}")
        return r

    def barrett(self, a):
        n = self.next("R")
        h = self.mulhw(a, self.c16([BV] * NW))
        s = self.add16(h, self.c16([512] * NW))
        t = self.sraw(s, 10)
        m = self.mullw(t, self.q16())
        r = self.sub16(a, m, check=False)
        r.bounds = (16, [enum_bound("barrett", barrett_true, sgn(iv, 16)) for iv in ivs_at(a, 16)])
        for x, k in ((a, "a"), (h, "h"), (s, "s"), (t, "t"), (m, "tq"), (r, "r")):
            self.tag(x, f"R{n}.{k}")
        return r

    def add(self, a, b):
        return self.add16(a, b)

    def sub(self, a, b):
        return self.sub16(a, b)

    def accumulate(self, acc, r):
        s = self.add16(acc, r)
        self.tag(s, f"A{self.next('A')}.s")
        return s

    def butterfly(self, x, y, s, d):
        n = self.next("B")
        for v, t in ((x, "x"), (y, "y"), (s, "s"), (d, "d")):
            self.tag(v, f"B{n}.{t}")

    def _shuf_tags(self, ins, outs):
        n = self.next("S")
        for k, v in enumerate(ins):
            self.tag(v, f"S{n}.i{k}")
        for k, v in enumerate(outs):
            self.tag(v, f"S{n}.o{k}")
        return outs

    def swap128(self, a, b):
        return self._shuf_tags((a, b), (self.shuffle("perm2i128", a, b, 0x20),
                                        self.shuffle("perm2i128", a, b, 0x31)))

    def swap64(self, a, b):
        return self._shuf_tags((a, b), (self.shuffle("unpckl64", a, b), self.shuffle("unpckh64", a, b)))

    def swap32(self, a, b):
        x = self.shuffle("blendd", a, self.shift64("sllq", b, 32), 0xAA)
        y = self.shuffle("blendd", self.shift64("srlq", a, 32), b, 0xAA)
        return self._shuf_tags((a, b), (x, y))

    def swap_pairs(self, a):
        """The two words of each 32-bit unit swapped, by one `vpshufb`."""
        x = ivs_at(a, 16)
        ctl = self.c8([k ^ 2 for k in range(16)] * 2)
        return self._new("shufb", [a, ctl], 16, [x[i ^ 1] for i in range(NW)])

    def pair_sums(self, a):
        """Each 32-bit unit's low word added into its high word, the low word
        kept: `a + (a << 16)` in 16-bit lanes."""
        return self.add16(a, self.shift32("slld", a, 16))

    def blend16(self, a, b, imm):
        return self.blendw(a, b, imm)

    def add_q_if_negative(self, x):
        n = self.next("N")
        m = self.sraw(x, 15)
        f = self.pand(m, self.q16())
        r = self.add16(x, f, check=False)
        r.bounds = (16, [enum_bound("addq", addq_true, sgn(iv, 16)) for iv in ivs_at(x, 16)])
        for v, k in ((x, "x"), (m, "m"), (f, "f"), (r, "r")):
            self.tag(v, f"N{n}.{k}")
        return r

    def compress(self, d, base, off):
        n = self.next("C")
        lo, hi = self.spec["in"][base]
        halves = []
        for h in (0, 1):
            x = self._new("ldsxwd", [], 32, [(lo, hi)] * 8, imm=(base, off + 16 * h))
            self.inputs.append((base, off + 16 * h, x, 16))
            t = self.add32(self.shift32("slld", x, d), self.c32([Q // 2] * 8))
            e = self.shift32("srld", self.mulld(self.shift32("srld", t, 8), self.c32([40318] * 8)), 19)
            r = self.sub32(t, self.mulld(e, self.c32([Q] * 8)))
            below = self.sub32(self.c32([Q - 1] * 8), r)
            e2 = self.add32(e, self.shift32("srld", below, 31))
            m = self.pand(e2, self.c32([(1 << d) - 1] * 8))
            for v, k in ((x, "x"), (t, "t"), (e, "e"), (r, "r"), (below, "below"), (e2, "e1"), (m, "y")):
                self.tag(v, f"C{n}.{k}{h}")
            halves.append(m)
        p = self.packusdw(*halves)
        out = self.vpermq(p, 0xD8)
        self.tag(p, f"C{n}.packed")
        self.tag(out, f"C{n}.out")
        return out

    def fields12(self, base, off):
        n = self.next("D")
        lo = self._new("ldx", [], 8, [(0, 255)] * 16 + [(0, 0)] * 16, imm=(base, off))
        self.inputs.append((base, off, lo, 16))
        f = self._new("insx", [lo], 8, [(0, 255)] * 32, imm=(base, off + 8))
        self.inputs.append((base, off + 8, f, 16))
        g = self.shufb(f, self.c8(SPREAD))
        b = self.blendw(g, self.srlw(g, 4), 0xAA)
        r = self.pand(b, self.c16([0x0FFF] * NW))
        for v, k in ((lo, "lo"), (f, "bytes"), (g, "spread"), (b, "blend"), (r, "fields")):
            self.tag(v, f"D{n}.{k}")
        return r

    def reduce12(self, x):
        n = self.counts["D"] - 1
        r1 = self.sub16(x, self.q16())
        m = self.sraw(r1, 15)
        f = self.pand(m, self.q16())
        r = self.add16(r1, f, check=False)
        r.bounds = (16, [enum_bound("reduce12", reduce12_true, uns(iv, 16)) for iv in ivs_at(x, 16)])
        for v, k in ((r1, "r"), (m, "m"), (f, "f"), (r, "out")):
            self.tag(v, f"D{n}.{k}")
        return r

    def cbd2(self, base, off):
        n = self.next("E")
        w = self.g.load(base, off, (8, [(0, 255)] * 32))
        self.inputs.append((base, off, w, 32))
        m55, m03 = self.c8([0x55] * 32), self.c8([0x03] * 32)
        d = self.bytes2("add8", self.pand(w, m55), self.pand(self.srlw(w, 1), m55))
        f = [self.pand(d, m03)] + [self.pand(self.srlw(d, k), m03) for k in (2, 4, 6)]
        lo = self.bytes2("sub8", f[0], f[1])
        hi = self.bytes2("sub8", f[2], f[3])
        u = [self.unpck8("unpckl8", lo, hi), self.unpck8("unpckh8", lo, hi)]
        ext = []
        for v in u:
            bv = ivs_at(v, 8)
            for op in ("unpckl8", "unpckh8"):
                dup = self.unpck8(op, v, v)
                dup.bounds = (16, [full(16)] * NW)
                # Each word is a byte twice; shifted right arithmetically by
                # eight it is that byte sign-extended.
                src = [bv[h + (8 if op == "unpckh8" else 0) + k] for h in (0, 16) for k in range(8)]
                ext.append(self._new("sraw", [dup], 16, [sgn(iv, 8) for iv in src], imm=8))
        outs = [self.shuffle("perm2i128", ext[0], ext[1], 0x20), self.shuffle("perm2i128", ext[2], ext[3], 0x20),
                self.shuffle("perm2i128", ext[0], ext[1], 0x31), self.shuffle("perm2i128", ext[2], ext[3], 0x31)]
        for v, k in ((w, "w"), (d, "d"), (lo, "lo"), (hi, "hi"), (u[0], "u0"), (u[1], "u1")):
            self.tag(v, f"E{n}.{k}")
        for k, v in enumerate(ext):
            self.tag(v, f"E{n}.x{k}")
        for k, v in enumerate(outs):
            self.tag(v, f"E{n}.o{k}")
        return outs


def pack(w, lanes):
    """Lanes of width `w` (any sign) as four 64-bit words."""
    k = 64 // w
    m = (1 << w) - 1
    return [sum((lanes[k * i + j] & m) << (w * j) for j in range(k)) for i in range(4)]


def unpack(w, words4):
    k = 64 // w
    m = (1 << w) - 1
    return [(x >> (w * j)) & m for x in words4 for j in range(k)]


class ExactBackend:
    """Vectors as sixteen signed 16-bit integers, with the portable code's
    semantics; sums wrap, as the instructions' do."""

    def __init__(self, bufs):
        self.bufs = bufs  # base -> (bytearray, start)
        self.out_ = {}

    def _bytes(self, base, off, n):
        buf, start = self.bufs[base]
        return bytes(buf[start + off:start + off + n])

    def inp(self, base, off):
        b = self._bytes(base, off, 32)
        return [s16(b[2 * i] | b[2 * i + 1] << 8) for i in range(NW)]

    def out(self, base, off, v):
        self.out_[(base, off)] = list(v)

    def fqmul_z(self, a, zl):
        return [montgomery_reduce(x * z) for x, z in zip(a, zl)]

    def fqmul(self, a, b):
        return [montgomery_reduce(x * y) for x, y in zip(a, b)]

    @staticmethod
    def qinv(a):
        return a

    def fqmul_by(self, a, _aq, b):
        return self.fqmul(a, b)

    def pair_sums(self, a):
        return self.add(a, [0 if i % 2 == 0 else a[i - 1] for i in range(NW)])

    def barrett(self, a):
        return [barrett_reduce(x) for x in a]

    def add(self, a, b):
        return [s16(x + y) for x, y in zip(a, b)]

    def sub(self, a, b):
        return [s16(x - y) for x, y in zip(a, b)]

    def accumulate(self, acc, r):
        return self.add(acc, r)

    def butterfly(self, *_):
        pass

    @staticmethod
    def swap128(a, b):
        return a[:8] + b[:8], a[8:] + b[8:]

    @staticmethod
    def swap64(a, b):
        return a[0:4] + b[0:4] + a[8:12] + b[8:12], a[4:8] + b[4:8] + a[12:16] + b[12:16]

    @staticmethod
    def swap32(a, b):
        x, y = [], []
        for u in range(4):
            x += a[4 * u:4 * u + 2] + b[4 * u:4 * u + 2]
            y += a[4 * u + 2:4 * u + 4] + b[4 * u + 2:4 * u + 4]
        return x, y

    @staticmethod
    def swap_pairs(a):
        return [a[i ^ 1] for i in range(NW)]

    @staticmethod
    def blend16(a, b, imm):
        return [b[i] if imm >> (i % 8) & 1 else a[i] for i in range(NW)]

    def add_q_if_negative(self, x):
        return [s16(v + ((v >> 15) & Q)) for v in x]

    def compress(self, d, base, off):
        return [compress_scalar(x, d) for x in self.inp(base, off)]

    def fields12(self, base, off):
        v = int.from_bytes(self._bytes(base, off, 24), "little")
        return [(v >> (12 * k)) & 0xFFF for k in range(NW)]

    def reduce12(self, x):
        return [reduce_12(v) for v in x]

    def cbd2(self, base, off):
        b = self._bytes(base, off, 32)
        c = []
        for i in range(8):
            c += cbd2_scalar(int.from_bytes(b[4 * i:4 * i + 4], "little"))
        return [c[16 * k:16 * k + 16] for k in range(4)]


class ModBackend(ExactBackend):
    """Vectors as integers modulo q: what the formula means. Compression is
    FIPS 203's, on integers."""

    def inp(self, base, off):
        return [x % Q for x in super().inp(base, off)]

    def out(self, base, off, v):
        self.out_[(base, off)] = list(v)

    def fqmul_z(self, a, zl):
        return [x * z * RINV % Q for x, z in zip(a, zl)]

    fqmul = fqmul_z

    def barrett(self, a):
        return list(a)

    def add(self, a, b):
        return [(x + y) % Q for x, y in zip(a, b)]

    def sub(self, a, b):
        return [(x - y) % Q for x, y in zip(a, b)]

    def add_q_if_negative(self, x):
        return list(x)

    def compress(self, d, base, off):
        return [compress_fips(x, d) for x in ExactBackend.inp(self, base, off)]

    def fields12(self, base, off):
        return [x % Q for x in super().fields12(base, off)]

    def reduce12(self, x):
        return [v % Q for v in x]

    def cbd2(self, base, off):
        return [[x % Q for x in v] for v in super().cbd2(base, off)]


# ---------------------------------------------------------------------------
# The formulas, as `avx2.rs` wrote them
# ---------------------------------------------------------------------------


def ct(bk, x, i, j, zl):
    """The forward butterfly on `x[i]`, `x[j]`: `t = zeta x[j]`,
    `(x[i] + t, x[i] - t)`."""
    xi, xj = x[i], x[j]
    t = bk.fqmul_z(xj, zl)
    x[j] = bk.sub(xi, t)
    x[i] = bk.add(xi, t)
    bk.butterfly(xi, xj, x[i], x[j])


def gs(bk, x, i, j, zl):
    """The inverse butterfly: `(barrett(x[i] + x[j]), zeta (x[j] - x[i]))`."""
    xi, xj = x[i], x[j]
    x[i] = bk.barrett(bk.add(xi, xj))
    x[j] = bk.fqmul_z(bk.sub(xj, xi), zl)
    bk.butterfly(xi, xj, x[i], x[j])


def bz(z):
    return [z] * NW


def k_ntt_top(bk):
    """The forward transform's layers pairing coefficients 128, 64 and 32
    apart, on one of its two register groups: for `ntt` in `avx2.rs`, which
    calls it with `a` at coefficient `16 i`, `i < 2`. Register `m` of the
    group, coefficients `32 m ..` from `a`, is the polynomial's register
    `i + 2 m`; the transformed group is stored back over it."""
    x = [bk.inp("a", 64 * m) for m in range(8)]
    for k in range(4):
        ct(bk, x, k, k + 4, bz(ZETAS[1]))
    for i, j, z in ((0, 2, 2), (1, 3, 2), (4, 6, 3), (5, 7, 3)):
        ct(bk, x, i, j, bz(ZETAS[z]))
    for k in range(4):
        ct(bk, x, 2 * k, 2 * k + 1, bz(ZETAS[4 + k]))
    for m in range(8):
        bk.out("a", 64 * m, x[m])


def k_ntt_bottom(bk):
    """The forward transform's other four layers and its final Barrett
    reduction, on the whole polynomial at `a`, after `ntt_top`: each register
    pair `2p, 2p + 1` in turn, the layer pairing coefficients 16 apart, then
    the three pairing 8, 4 and 2 apart on the pair shuffled so that partners
    line up across its two registers, shuffled back and reduced."""
    for p in range(8):
        x = [bk.inp("a", 64 * p), bk.inp("a", 64 * p + 32)]
        ct(bk, x, 0, 1, bz(ZETAS[8 + p]))
        x = list(bk.swap128(*x))
        ct(bk, x, 0, 1, NTT_8[p])
        x = list(bk.swap64(*x))
        ct(bk, x, 0, 1, NTT_4[p])
        x = list(bk.swap32(*x))
        ct(bk, x, 0, 1, NTT_2[p])
        x = bk.swap32(*x)
        x = bk.swap64(*x)
        x = bk.swap128(*x)
        bk.out("a", 64 * p, bk.barrett(x[0]))
        bk.out("a", 64 * p + 32, bk.barrett(x[1]))


def k_inv_ntt_bottom(bk):
    """The inverse transform's first four layers, on the whole polynomial at
    `a`: each register pair in turn, shuffled, the layers pairing
    coefficients 2, 4 and 8 apart, shuffled back, then the layer 16 apart."""
    for p in range(8):
        x = bk.swap128(bk.inp("a", 64 * p), bk.inp("a", 64 * p + 32))
        x = bk.swap64(*x)
        x = list(bk.swap32(*x))
        gs(bk, x, 0, 1, INV_2[p])
        x = list(bk.swap32(*x))
        gs(bk, x, 0, 1, INV_4[p])
        x = list(bk.swap64(*x))
        gs(bk, x, 0, 1, INV_8[p])
        x = list(bk.swap128(*x))
        gs(bk, x, 0, 1, bz(ZETAS[15 - p]))
        bk.out("a", 64 * p, x[0])
        bk.out("a", 64 * p + 32, x[1])


def k_inv_ntt_top(bk):
    """The inverse transform's last three layers, pairing coefficients 32,
    64 and 128 apart, and the scaling by `2^16 / 128 mod q`, on one of two
    register groups: for `inv_ntt` in `avx2.rs`, after `inv_ntt_bottom`,
    with `a` at coefficient `16 i`, `i < 2`, registers as in `ntt_top`."""
    x = [bk.inp("a", 64 * m) for m in range(8)]
    for k in range(4):
        gs(bk, x, 2 * k, 2 * k + 1, bz(ZETAS[7 - k]))
    for i, j, z in ((0, 2, 3), (1, 3, 3), (4, 6, 2), (5, 7, 2)):
        gs(bk, x, i, j, bz(ZETAS[z]))
    for k in range(4):
        gs(bk, x, k, k + 4, bz(ZETAS[1]))
    for m in range(8):
        bk.out("a", 64 * m, bk.fqmul_z(x[m], bz(INV_SCALE)))


def k_basemul_add(bk):
    """`o += a o b`, `Poly::basemul_add`, over the whole polynomials. A
    lane-wise product puts `a0 b0` in the even lanes and `a1 b1` in the odd;
    against `b` with its pairs' halves swapped, `a0 b1` and `a1 b0`. Swapping
    halves again lines each sum's terms up: `out0 = (a1 b1) zeta + a0 b0`,
    `out1 = a0 b1 + a1 b0`, every product Montgomery's. As LLVM compiled the
    intrinsics: `a q^-1` once for both of `a`'s products, the swap one
    `vpshufb`, and `out1` as `cross + (cross << 16)`, whose even lanes the
    blend drops. Four registers at a time, in formula order, so that their
    chains overlap; one at a time measured 30 percent slower than the
    intrinsics in one process."""
    for g0 in range(0, 16, 4):
        vs = range(g0, g0 + 4)
        x = {v: bk.inp("a", 32 * v) for v in vs}
        y = {v: bk.inp("b", 32 * v) for v in vs}
        xq = {v: bk.qinv(x[v]) for v in vs}
        same = {v: bk.fqmul_by(x[v], xq[v], y[v]) for v in vs}
        cross = {v: bk.fqmul_by(x[v], xq[v], bk.swap_pairs(y[v])) for v in vs}
        twisted = {v: bk.fqmul_z(bk.swap_pairs(same[v]), BASEMUL[v]) for v in vs}
        even = {v: bk.add(twisted[v], same[v]) for v in vs}
        odd = {v: bk.pair_sums(cross[v]) for v in vs}
        product = {v: bk.blend16(even[v], odd[v], 0xAA) for v in vs}
        for v in vs:
            if isinstance(bk, GraphBackend):
                for n, t in ((same[v], "same"), (cross[v], "cross"), (twisted[v], "twisted"),
                             (even[v], "even"), (odd[v], "odd"), (product[v], "product")):
                    bk.tag(n, f"P{v}.{t}")
            bk.out("o", 32 * v, bk.accumulate(bk.inp("o", 32 * v), product[v]))


def compress_kernel(d):
    def k(bk):
        for v in range(16):
            bk.out("o", 32 * v, bk.compress(d, "a", 32 * v))
    k.__doc__ = f"""`Compress_{d}` of every coefficient of `a` into `o`, by the scalar
    `compress`'s arithmetic in 32-bit lanes: `t = (x << {d}) + q/2`, the
    estimate `e = ((t >> 8) 40318) >> 19` of `t / q`, one added where
    `t - e q` reached `q` (the sign bit of `(q - 1) - (t - e q)`), the low
    {d} bits kept; packed back to 16 bits and put in order."""
    return k


def k_decode12(bk):
    """`ByteDecode_12` of the 384 bytes at `a` into `o`, with the reduction
    modulo `q`: sixteen twelve-bit fields from each 24 bytes, spread into
    words by `vpshufb`, the odd words shifted down four, masked; then
    `reduce_12`'s subtraction of `q` and masked addition back."""
    for v in range(16):
        bk.out("o", 32 * v, bk.reduce12(bk.fields12("a", 24 * v)))


def k_cbd2(bk):
    """`SamplePolyCBD_2` of the 128 bytes at `a` into `o`: each byte's two
    nibbles give two coefficients, the count of a nibble's low two bits less
    the count of its high two, formed for 32 bytes at once by adding the
    masked word to itself shifted, then interleaved and sign-extended in
    order."""
    for c in range(4):
        for j, o in enumerate(bk.cbd2("a", 32 * c)):
            bk.out("o", 128 * c + 32 * j, o)


def k_normalize(bk):
    """`Poly::normalize`: Barrett-reduce, then add `q` where the result is
    negative, the sign taken by an arithmetic shift, in place at `a`."""
    for v in range(16):
        bk.out("a", 32 * v, bk.add_q_if_negative(bk.barrett(bk.inp("a", 32 * v))))


def k_to_mont(bk):
    """`Poly::to_mont`: Montgomery multiplication by `2^32 mod q`, in place
    at `a`."""
    for v in range(16):
        bk.out("a", 32 * v, bk.fqmul_z(bk.inp("a", 32 * v), bz(R2)))


def k_add_assign(bk):
    """`Poly::add_assign`: `a += b`, coefficient by coefficient."""
    for v in range(16):
        bk.out("a", 32 * v, bk.accumulate(bk.inp("a", 32 * v), bk.inp("b", 32 * v)))


def k_reduce(bk):
    """`Poly::reduce`: Barrett-reduce every coefficient, in place at `a`."""
    for v in range(16):
        bk.out("a", 32 * v, bk.barrett(bk.inp("a", 32 * v)))


H = 16384
# The bounds the kernels' inputs are promised: their preconditions, which the
# proof maps carry per lane. The forward transform's input at most q in
# magnitude (sampled noise, decompressed and decoded coefficients are inside
# it); the inverse's below 2^14 in magnitude (callers Barrett-reduce first;
# the schoolbook tests pass an unreduced product, inside this too). Base
# multiplication's operands at most q in magnitude (sampled and decoded
# coefficients in [0, q), transform outputs in [-1665, 1665]), its
# accumulator at most 8q (k <= 4 products, each well under q, from zero).
# Compression's input in [0, q), as for the scalar function; additions'
# operands below 2^14 in magnitude; the reductions and the conversion take any
# 16-bit value. The block kernels' inputs are the outputs of the kernels
# before them, bounded by what the graph proves. The integers are the
# portable code's on every input, these bounds or not: past them a sum wraps,
# in the instructions as in the intrinsics they replace.
KERNELS = [
    # name, function, spec
    ("ntt_top", k_ntt_top, {"in": {"a": (-Q, Q)}, "inplace": ("a",)}),
    ("ntt_bottom", k_ntt_bottom, {"in": {"a": "ntt_top"}, "inplace": ("a",)}),
    ("inv_ntt_bottom", k_inv_ntt_bottom, {"in": {"a": (-H, H - 1)}, "inplace": ("a",)}),
    ("inv_ntt_top", k_inv_ntt_top, {"in": {"a": "inv_ntt_bottom"}, "inplace": ("a",)}),
    ("basemul_add", k_basemul_add, {"in": {"a": (-Q, Q), "b": (-Q, Q), "o": (-8 * Q, 8 * Q)},
                                    "inplace": ("o",)}),
] + [
    (f"compress_{d}", compress_kernel(d), {"in": {"a": (0, Q - 1)}, "inplace": (), "exact_meaning": True})
    for d in COMPRESS_WIDTHS
] + [
    ("decode12", k_decode12, {"in": {"a": "bytes"}, "inplace": (), "bytes": {"a": 384}}),
    ("cbd2", k_cbd2, {"in": {"a": "bytes"}, "inplace": (), "bytes": {"a": 128}}),
    ("normalize", k_normalize, {"in": {"a": I16}, "inplace": ("a",)}),
    ("to_mont", k_to_mont, {"in": {"a": I16}, "inplace": ("a",)}),
    ("add_assign", k_add_assign, {"in": {"a": (-H, H - 1), "b": (-H, H - 1)}, "inplace": ("a",)}),
    ("reduce", k_reduce, {"in": {"a": I16}, "inplace": ("a",)}),
]


# ---------------------------------------------------------------------------
# Build and check
# ---------------------------------------------------------------------------


def out_bound(g):
    return (min(iv[0] for (_, _, n) in g.outputs for iv in n.bounds[1]),
            max(iv[1] for (_, _, n) in g.outputs for iv in n.bounds[1]))


def resolve_specs():
    """Replace each input bound named after a kernel with the widest bound
    the graph proved for that kernel's outputs."""
    done = {}
    out = []
    for name, fn, spec in KERNELS:
        spec = dict(spec, **{"in": dict(spec["in"])})
        for base, iv in spec["in"].items():
            if isinstance(iv, str) and iv != "bytes":
                spec["in"][base] = done[iv]
        g = G.Graph(f"mlkem_{name}")
        fn(GraphBackend(g, spec))
        done[name] = out_bound(g)
        out.append((name, fn, spec))
    return out


class MapAlloc(G.Alloc):
    """`Alloc` that records, per emitted instruction, the node it was
    emitted for."""

    def __init__(self, g, order):
        super().__init__(g, order)
        self.rec = []

    def emit(self, op, dst, srcs, imm=None):
        self.rec.append({"op": op, "dst": dst, "node": self.order[self.pos].id})
        super().emit(op, dst, srcs, imm)


LOADS = ("ld", "ldx", "insx", "ldsxwd")


def build(name, fn, spec):
    g = G.Graph(f"mlkem_{name}")
    bk = GraphBackend(g, spec)
    fn(bk)
    order = G.schedule(g)
    al = MapAlloc(g, order)
    prog = al.run()
    assert len(prog) == len(al.rec)
    check_in_place(name, spec, prog)
    return g, bk, al, prog


def check_in_place(name, spec, prog):
    """An in-place kernel reads its buffer only through explicit loads, and
    never a vector after an output has been stored over it."""
    for base in spec["inplace"]:
        stored = set()
        for op, dst, srcs, imm in prog:
            if op == "store" and imm[0] == base:
                stored.add(imm[1])
            elif op in LOADS and imm[0] == base:
                assert imm[1] not in stored, f"{name}: {base} + {imm[1]} loaded after a store over it"
            else:
                for s in srcs:
                    assert not (isinstance(s, tuple) and s[0] == "mem" and s[1] == base), (
                        f"{name}: {base} read as a memory operand")


def shadow(g, al, prog):
    """Run the program on node names instead of values: which node each
    register holds after every instruction. Returns, per multiplication,
    the nodes of its operands, and fails if any instruction's operands are
    not its node's arguments."""
    byid = {x.id: x for x in g.nodes}
    regs = [None] * G.NREGS

    def node_of(s):
        if s[0] == "reg":
            return regs[s[1]]
        if s[0] == "const_v":
            c = [x for x in g.nodes if x.op == "cvec" and x.imm == s[1]]
            assert len(c) == 1
            return c[0].id
        if s[0] == "mem":
            assert s[1] != "t", "a spill"
            return g._mem[(s[1], s[2])].id
        raise AssertionError(s)

    muls = []
    for i, ((op, dst, srcs, imm), r) in enumerate(zip(prog, al.rec)):
        n = byid[r["node"]]
        if op in ("load", "copy"):
            regs[dst] = node_of(srcs[0])
            continue
        if op == "store":
            assert regs[srcs[0]] in [m.id for (b, o, m) in g.outputs if (b, o) == imm], (op, imm)
            continue
        assert op == n.op, (op, n)
        got = [node_of(s) for s in srcs]
        want = [a.id for a in n.args]
        if n.op in G.COMMUTES:
            assert sorted(got) == sorted(want), (i, op, got, want)
        else:
            assert got == want, (i, op, got, want)
        if op in ("mulhw", "mullw", "mulld"):
            ops = []
            for s, nid in zip(srcs, got):
                o = {"node": nid}
                if s[0] == "reg":
                    o["reg"] = s[1]
                elif s[0] == "const_v":
                    o["const"] = list(s[1])
                else:
                    o["mem"] = [s[1], s[2]]
                ops.append(o)
            muls.append({"dst": dst, "node": n.id, "op": op, "operands": ops, "prog": i})
        regs[dst] = n.id
    return muls


class FlatMem:
    """Memory as byte buffers: `base -> (bytearray, start)`, the kernel's
    pointer being `start` bytes into the buffer. Reads and writes outside
    the buffer fail."""

    def __init__(self, bufs):
        self.bufs = bufs

    def _at(self, base, off, n):
        buf, start = self.bufs[base]
        at = start + off
        assert 0 <= at and at + n <= len(buf), f"{base} + {off}: {n} bytes outside the buffer"
        return buf, at

    def __getitem__(self, key):
        n = key[2] if len(key) > 2 else 32
        buf, at = self._at(key[0], key[1], n)
        return [int.from_bytes(buf[at + 8 * i:at + 8 * i + 8], "little") for i in range(n // 8)]

    def __setitem__(self, key, words4):
        buf, at = self._at(key[0], key[1], 32)
        for i, w in enumerate(words4):
            buf[at + 8 * i:at + 8 * i + 8] = (w & G.M64).to_bytes(8, "little")


def i16_bytes(c):
    return bytearray(b"".join((x & M16).to_bytes(2, "little") for x in c))


def bytes_i16(b, at=0, n=N):
    return [s16(b[at + 2 * i] | b[at + 2 * i + 1] << 8) for i in range(n)]


def sim(prog, bufs):
    G.Sim(FlatMem(bufs)).run_lanes(prog)


def extents(prog):
    """The bytes from each base's pointer the program reads or writes."""
    ext = {}
    for op, dst, srcs, imm in prog:
        if op in LOADS:
            ext[imm[0]] = max(ext.get(imm[0], 0), imm[1] + (32 if op == "ld" else 16))
        elif op == "store":
            ext[imm[0]] = max(ext.get(imm[0], 0), imm[1] + 32)
        for s in srcs:
            if isinstance(s, tuple) and s[0] == "mem":
                ext[s[1]] = max(ext.get(s[1], 0), s[2] + 32)
    return ext


def lanes_in(rng, iv, mode, wide):
    lo, hi = I16 if wide else iv
    if mode == 1:
        return [hi] * NW
    if mode == 2:
        return [lo] * NW
    if mode == 3:
        return [hi if i % 2 == 0 else lo for i in range(NW)]
    if mode == 4:
        return [0] * NW
    if mode == 5:
        pick = [x for x in (lo, hi, 0, 1, -1, lo + 1, hi - 1) if lo <= x <= hi]
        return [rng.choice(pick) for _ in range(NW)]
    return [rng.randint(lo, hi) for _ in range(NW)]


def check(name, fn, spec, g, bk, prog, trials):
    rng = random.Random(sum(map(ord, name)))
    bounds_out = {(b, o): n.bounds[1] for (b, o, n) in g.outputs}
    ext = extents(prog)
    for t in range(trials):
        wide = t % 10 == 9
        mode = t % 6 if t < 60 else 0
        bufs = {}
        for base, n in ext.items():
            iv = spec["in"].get(base)
            if iv is None:
                bufs[base] = (bytearray(rng.getrandbits(8) for _ in range(n)), 0)
            elif iv == "bytes":
                pick = [lambda: rng.getrandbits(8), lambda: 255, lambda: 0,
                        lambda: rng.choice((0, 255, 0x55, 0xAA)), lambda: rng.getrandbits(8),
                        lambda: rng.getrandbits(8)][mode]
                bufs[base] = (bytearray(pick() for _ in range(n)), 0)
            else:
                c = []
                for _ in range(n // 32):
                    c += lanes_in(rng, iv, mode, wide)
                bufs[base] = (i16_bytes(c), 0)
        ex = ExactBackend({k: (bytearray(v[0]), 0) for k, v in bufs.items()})
        fn(ex)
        md = ModBackend({k: (bytearray(v[0]), 0) for k, v in bufs.items()})
        fn(md)
        sim(prog, bufs)
        for key, want in ex.out_.items():
            got = bytes_i16(bufs[key[0]][0], key[1], NW)
            want = [s16(x) for x in want]
            assert got == want, f"{name}: trial {t} {key} differs from the portable integers\n{got}\n{want}"
            if not wide:
                if spec.get("exact_meaning"):
                    assert got == md.out_[key], f"{name}: trial {t} {key} differs from FIPS 203"
                else:
                    assert [x % Q for x in got] == [x % Q for x in md.out_[key]], (
                        f"{name}: trial {t} {key} differs modulo q")
                for x, iv in zip(got, bounds_out[key]):
                    assert iv[0] <= x <= iv[1], f"{name}: trial {t} {key} {x} outside {iv}"


# ---------------------------------------------------------------------------
# Every routine whole, against an independent transcription of the portable
# loops
# ---------------------------------------------------------------------------


def fqmul_s(a, b):
    return montgomery_reduce(a * b)


def ref_ntt(c):
    c = list(c)
    k, ln = 1, 128
    while ln >= 2:
        start = 0
        while start < N:
            zeta = ZETAS[k]
            k += 1
            for j in range(start, start + ln):
                t = fqmul_s(zeta, c[j + ln])
                c[j], c[j + ln] = s16(c[j] + t), s16(c[j] - t)
            start += 2 * ln
        ln >>= 1
    return [barrett_reduce(x) for x in c]


def ref_inv_ntt(c):
    c = list(c)
    k, ln = 127, 2
    while ln <= 128:
        start = 0
        while start < N:
            zeta = ZETAS[k]
            k -= 1
            for j in range(start, start + ln):
                t = c[j]
                c[j] = barrett_reduce(s16(t + c[j + ln]))
                c[j + ln] = fqmul_s(zeta, s16(c[j + ln] - t))
            start += 2 * ln
        ln <<= 1
    return [fqmul_s(x, INV_SCALE) for x in c]


def ref_basemul_add(acc, a, b):
    acc = list(acc)
    for i in range(N // 4):
        zeta = ZETAS[64 + i]
        for off, z in ((0, zeta), (2, -zeta)):
            at = 4 * i + off
            a0, a1, b0, b1 = a[at], a[at + 1], b[at], b[at + 1]
            p0 = s16(fqmul_s(fqmul_s(a1, b1), z) + fqmul_s(a0, b0))
            p1 = s16(fqmul_s(a0, b1) + fqmul_s(a1, b0))
            acc[at] = s16(acc[at] + p0)
            acc[at + 1] = s16(acc[at + 1] + p1)
    return acc


def ref_decode12(data):
    """`byte_decode(.., 12, ..)`: eight fields from each twelve bytes, then
    `reduce_12`."""
    out = []
    for g in range(32):
        v = int.from_bytes(data[12 * g:12 * g + 12], "little")
        out += [reduce_12((v >> (12 * k)) & 0xFFF) for k in range(8)]
    return out


def ref_cbd2(data):
    out = []
    for i in range(32):
        out += cbd2_scalar(int.from_bytes(data[4 * i:4 * i + 4], "little"))
    return out


def run(progs, name, polys, at=None):
    """One kernel call as `avx2.rs` makes it: `polys` maps each base to a
    `bytearray`, and the kernel's pointers are `at[base]` bytes into them."""
    at = at or {}
    sim(progs[name], {b: (buf, at.get(b, 0)) for b, buf in polys.items()})


def drive_ntt(progs, c):
    a = i16_bytes(c)
    for i in range(2):
        run(progs, "ntt_top", {"a": a}, {"a": 32 * i})
    run(progs, "ntt_bottom", {"a": a})
    return bytes_i16(a)


def drive_inv_ntt(progs, c):
    a = i16_bytes(c)
    run(progs, "inv_ntt_bottom", {"a": a})
    for i in range(2):
        run(progs, "inv_ntt_top", {"a": a}, {"a": 32 * i})
    return bytes_i16(a)


def drive2(progs, name, a, b=None, o=None, nbytes_a=None):
    polys = {"a": a if isinstance(a, bytearray) else i16_bytes(a)}
    if b is not None:
        polys["b"] = i16_bytes(b)
    polys["o"] = i16_bytes(o if o is not None else [0x5A5A] * N)
    if name in ("normalize", "to_mont", "reduce", "add_assign"):
        del polys["o"]
        run(progs, name, polys)
        return bytes_i16(polys["a"])
    run(progs, name, polys)
    return bytes_i16(polys["o"])


def check_whole(progs, trials):
    rng = random.Random(203)
    shapes = [lambda: [Q] * N, lambda: [-Q] * N, lambda: [Q if i % 2 else -Q for i in range(N)],
              lambda: [0] * N, lambda: [rng.choice((Q, -Q, 0, Q - 1, 1 - Q)) for _ in range(N)]]
    for t in range(trials):
        c = shapes[t]() if t < len(shapes) else [rng.randint(-Q, Q) for _ in range(N)]
        assert drive_ntt(progs, c) == ref_ntt(c), f"ntt: whole-transform trial {t} differs"
        ci = [x * 4 for x in c] if t % 2 else c  # some inputs far past q, inside 2^14
        assert drive_inv_ntt(progs, ci) == ref_inv_ntt(ci), f"inv_ntt: whole-transform trial {t} differs"
        w = [rng.randint(*I16) for _ in range(N)]  # past every bound: wrapping
        assert drive_ntt(progs, w) == ref_ntt(w), f"ntt: wide trial {t} differs"
        assert drive_inv_ntt(progs, w) == ref_inv_ntt(w), f"inv_ntt: wide trial {t} differs"
        a = shapes[t]() if t < len(shapes) else [rng.randint(-Q, Q) for _ in range(N)]
        b = [rng.randint(-Q, Q) for _ in range(N)]
        acc = [rng.randint(-Q, Q) for _ in range(N)]
        want = acc
        for _ in range(4):
            want = ref_basemul_add(want, a, b)
            acc = drive2(progs, "basemul_add", a, b, acc)
        assert acc == want, f"basemul_add: trial {t} differs"
        x = [rng.randint(-H, H - 1) for _ in range(N)]
        y = [rng.randint(-H, H - 1) for _ in range(N)]
        assert drive2(progs, "add_assign", x, y) == [s16(p + q) for p, q in zip(x, y)], f"add_assign {t}"
        data = bytearray(rng.getrandbits(8) for _ in range(384))
        if t == 0:
            data = bytearray([255] * 384)
        assert drive2(progs, "decode12", data) == ref_decode12(data), f"decode12: trial {t}"
        data = bytearray(rng.getrandbits(8) for _ in range(128))
        if t < 3:
            data = bytearray([(0, 255, 0x0F)[t]] * 128)
        assert drive2(progs, "cbd2", data) == ref_cbd2(data), f"cbd2: trial {t}"
    # Every 16-bit value through the reductions and the conversion.
    for chunk in range(256):
        c = [s16(chunk * 256 + i) for i in range(N)]
        assert drive2(progs, "reduce", c) == [barrett_reduce(x) for x in c], f"reduce: chunk {chunk}"
        assert drive2(progs, "normalize", c) == [s16(barrett_reduce(x) + ((barrett_reduce(x) >> 15) & Q))
                                                 for x in c], f"normalize: chunk {chunk}"
        assert drive2(progs, "to_mont", c) == [fqmul_s(x, R2) for x in c], f"to_mont: chunk {chunk}"
    # Compression at every x in [0, q), each width: every rounding boundary.
    for d in COMPRESS_WIDTHS:
        for base in range(0, Q, N):
            c = [min(base + i, Q - 1) for i in range(N)]
            got = drive2(progs, f"compress_{d}", c)
            assert got == [compress_scalar(x, d) for x in c] == [compress_fips(x, d) for x in c], (
                f"compress_{d}: from {base}")
    # Every twelve-bit field value, at every position.
    for base in range(0, 4096, N):
        fields = [(base + 17 * i) % 4096 for i in range(N)]
        data = bytearray()
        for g in range(32):
            data += sum(f << (12 * k) for k, f in enumerate(fields[8 * g:8 * g + 8])).to_bytes(12, "little")
        assert drive2(progs, "decode12", data) == [reduce_12(f) for f in fields], f"decode12: from {base}"


# ---------------------------------------------------------------------------
# Proof maps
# ---------------------------------------------------------------------------

_HERE = os.path.dirname(os.path.abspath(__file__))
MAP_DIR = os.path.join(_HERE, "mlkem_avx2_proof_map")
RUST_PATH = os.path.join(_HERE, "..", "crates", "ic-mlkem", "src", "avx2_kernels.rs")
MAP_ABOUT = ("Proof map of the ML-KEM AVX2 kernel `%s`: the scheduled graph, what each node means, "
             "the instruction and register defining each node, every multiplication with the nodes it "
             "multiplies, the coefficient or byte each input and output lane holds with the bounds "
             "assumed (inputs: preconditions) and proved (outputs: postconditions), and the constant "
             "table. Generated by scripts/gen_mlkem_avx2.py for IronProof's functional targets; edit "
             "that, not this.")


def vec_map(spec, base, off, n, nbytes):
    w, ivs = n.bounds
    d = {"base": base, "off": off, "node": n.id, "lane_bits": w, "bounds": [list(iv) for iv in ivs]}
    if spec["in"].get(base) == "bytes":
        d["bytes"] = [off, off + nbytes]
    else:
        d["coefficients"] = [off // 2 + l for l in range(len(ivs))]
    return d


def proof_map(name, spec, g, bk, al, prog, consts):
    byid = {x.id: x for x in g.nodes}
    muls = shadow(g, al, prog)
    defs = {}
    for i, r in enumerate(al.rec):
        n = byid[r["node"]]
        if r["op"] == n.op and r["dst"] is not None:
            defs[n.id] = {"prog": i, "reg": r["dst"]}
    used = set()
    for n in al.order:
        used.add(n.id)
        used.update(a.id for a in n.args)
    nodes = []
    for n in [x for x in g.nodes if x.id in used]:
        d = {"id": n.id, "op": n.op, "args": [a.id for a in n.args], "lane_bits": n.bounds[0],
             "bounds": [list(iv) for iv in n.bounds[1]]}
        if n.imm is not None:
            d["imm"] = list(n.imm) if isinstance(n.imm, tuple) else n.imm
        if n.base is not None:
            d["base"], d["off"] = n.base, n.off
        if n.id in defs:
            d["def"] = defs[n.id]
        if n.id in bk.tags:
            d["tags"] = bk.tags[n.id]
        nodes.append(d)
    return {
        "about": MAP_ABOUT % name,
        "kernel": name,
        "nodes": nodes,
        "inputs": [vec_map(spec, b, o, n, nb) for (b, o, n, nb) in bk.inputs],
        "outputs": [vec_map(spec, b, o, n, 32) for (b, o, n) in g.outputs],
        "preconditions": {b: (list(iv) if iv != "bytes" else "any bytes") for b, iv in spec["in"].items()},
        "muls": muls,
        "constants": {"q": Q, "qinv": QINV, "barrett_v": BV, "words64": consts},
    }


def map_text(m):
    """One node, mul or text line per line, keys sorted, trailing newline."""

    def dump(x):
        return json.dumps(x, sort_keys=True)

    out = ["{"]
    keys = sorted(m)
    for i, k in enumerate(keys):
        comma = "," if i < len(keys) - 1 else ""
        v = m[k]
        if isinstance(v, list):
            out.append(f"{dump(k)}: [")
            out.extend("  " + dump(x) + ("," if j < len(v) - 1 else "") for j, x in enumerate(v))
            out.append("]" + comma)
        else:
            out.append(f"{dump(k)}: {dump(v)}{comma}")
    out.append("}")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# Rust
# ---------------------------------------------------------------------------


def kernel_consts(results):
    consts = G.Consts()
    for name, *_ in KERNELS:
        G.register_consts(results[name][3], consts)
    words = consts.layout()
    return consts, words


def write_rust(path, results):
    consts, words = kernel_consts(results)
    out = []
    w = out.append
    w("//! ML-KEM's AVX2 routines that see secrets, each kernel one `asm!`")
    w("//! block.")
    w("//!")
    w("//! GENERATED by `scripts/gen_mlkem_avx2.py`; edit that, not this. The")
    w("//! script's notes say why these are assembly, how the formulas are lowered")
    w("//! and bounded, and how the emitted instructions are checked before they")
    w("//! are written; `scripts/mlkem_avx2_proof_map/` holds the proof maps,")
    w("//! with each kernel's input bounds (its preconditions) and the output")
    w("//! bounds it was proved to keep.")
    w("//!")
    w("//! A register is sixteen coefficients, `i16`, in order. Every kernel reads")
    w("//! and writes through the pointers it is given and reads constants from")
    w("//! its table; nothing branches, every address is one of those registers")
    w("//! plus a constant, and every instruction is an integer-domain AVX2 one.")
    w("//! `vpmullw`, `vpmulhw` and `vpmulld` are on Intel's MCDT list: every")
    w("//! caller runs inside `crate::scheme::mcdt_and_wipe`'s guard, outside")
    w("//! these blocks. `crate::avx2` makes the calls.")
    w("")
    w("#![allow(clippy::missing_safety_doc)]")
    w("")
    w("use core::arch::asm;")
    w("")
    w("/// The constants, 32-byte aligned for the vector operands.")
    w("#[repr(C, align(32))]")
    w("struct ConstTable<const K: usize>([u64; K]);")
    w("")
    spill = max(results[name][4] for name, *_ in KERNELS)
    assert spill == 0, "a kernel spills; the Rust side provides no spill space"
    w("#[rustfmt::skip]")
    w(f"static CONSTS: ConstTable<{len(words)}> = ConstTable([")
    for i in range(0, len(words), 4):
        w("    " + ", ".join(f"0x{x:016x}" for x in words[i:i + 4]) + ",")
    w("]);")
    w("")
    for name, fn, spec in KERNELS:
        g, bk, al, prog, nspill = results[name]
        text = G.to_text(prog, consts)
        for line in (fn.__doc__ or "").strip().splitlines():
            w(f"/// {line.strip()}" if line.strip() else "///")
        n_mul = sum(1 for q in prog if q[0] in ("mulhw", "mullw", "mulld"))
        w("///")
        w(f"/// {len(prog)} instructions, {n_mul} of them multiplications; nothing spilled.")
        pre = []
        for base, iv in spec["in"].items():
            if iv != "bytes":
                pre.append(f"`{base}`'s coefficients in `[{iv[0]}, {iv[1]}]`")
        if pre:
            w("///")
            for line in textwrap.wrap("Proved for " + ", ".join(pre) + "; the outputs' bounds are in the proof map.",
                                      76):
                w(f"/// {line}")
        w("///")
        w("/// # Safety")
        w("///")
        ext = extents(prog)
        written = {imm[0] for op, _, _, imm in prog if op == "store"}
        parts = []
        for base in ("o", "a", "b"):
            if base in ext:
                verb = "readable and writable" if base in written and base in spec["in"] else (
                    "writable" if base in written else "readable")
                unit = "bytes" if spec["in"].get(base) == "bytes" else "`i16`s"
                count = ext[base] if unit == "bytes" else ext[base] // 2
                parts.append(f"`{base}` must be {verb} for {count} {unit}")
        safety = "The CPU must have AVX2. " + "; ".join(parts) + "."
        if "o" in ext and len([b for b in ext if b != "o"]):
            safety += " `o` must not overlap the others."
        for line in textwrap.wrap(safety, 76):
            w(f"/// {line}")
        w("#[inline(never)]")
        params = []
        for r in ("o", "a", "b"):
            if r in ext:
                ty = "i16" if spec["in"].get(r) != "bytes" else "u8"
                params.append(f"{r}: *{'mut' if r in written else 'const'} {ty}")
        w(f"pub(crate) unsafe fn {name}({', '.join(params)}) {{")
        w("    // SAFETY: the caller's contract above; every address in the text is")
        w("    // one of the pointer registers plus a constant within the bounds it")
        w("    // states, or the constant table plus an offset inside it. The block")
        w("    // uses `ymm0`-`ymm15` only and declares all sixteen clobbered, pushes")
        w("    // nothing, leaves the flags alone and ends with `vzeroupper`.")
        w("    unsafe {")
        w("        asm!(")
        w('            ".p2align 6",')
        for line in text:
            w(f'            "{line}",')
        w('            "vzeroupper",')
        for r in ("o", "a", "b"):
            if r in ext:
                w(f"            {r} = in(reg) {r},")
        if any("{c}" in line for line in text):
            w("            c = in(reg) CONSTS.0.as_ptr(),")
        regs = ", ".join(f'out("xmm{i}") _' for i in range(16))
        w(f"            {regs},")
        w("            options(nostack, preserves_flags),")
        w("        );")
        w("    }")
        w("}")
        w("")
    open(path, "w", newline="\n").write("\n".join(out))
    import subprocess
    subprocess.run(["rustfmt", "--edition", "2021", path], check=True)


def proof_maps(results):
    consts, words = kernel_consts(results)
    out = {}
    for name, fn, spec in KERNELS:
        g, bk, al, prog, _ = results[name]
        m = proof_map(name, spec, g, bk, al, prog, [f"0x{x:016x}" for x in words])
        m["text"] = G.to_text(prog, consts)
        out[f"{name}.json"] = map_text(m)
    return out


def compare_committed(results):
    import tempfile
    bad = []
    with tempfile.TemporaryDirectory() as d:
        tmp = os.path.join(d, "avx2_kernels.rs")
        write_rust(tmp, results)
        if not os.path.exists(RUST_PATH) or open(tmp, newline="").read() != open(RUST_PATH, newline="").read():
            bad.append(os.path.normpath(RUST_PATH))
    for fname, text in proof_maps(results).items():
        path = os.path.join(MAP_DIR, fname)
        if not os.path.exists(path) or open(path, newline="").read() != text:
            bad.append(path)
    if bad:
        print("out of date, rerun scripts/gen_mlkem_avx2.py:\n  " + "\n  ".join(bad), file=sys.stderr)
        sys.exit(1)
    print("committed Rust file and proof maps match", file=sys.stderr)


def main():
    check_only = "--check" in sys.argv
    trials = 200
    for a in sys.argv[1:]:
        if a.startswith("--trials="):
            trials = int(a.split("=")[1])
    # In the order the formula builds them, as gen_mldsa_avx2.py does.
    G.SCHED = "id"
    results = {}
    progs = {}
    for name, fn, spec in resolve_specs():
        g, bk, al, prog = build(name, fn, spec)
        check(name, fn, spec, g, bk, prog, trials)
        n_mul = sum(1 for q in prog if q[0] in ("mulhw", "mullw", "mulld"))
        print(f"mlkem {name}: {len(prog)} instructions, {n_mul} multiplications, {al.nspill} spills, "
              f"inputs {spec['in']}, outputs within {out_bound(g)}", file=sys.stderr)
        results[name] = (g, bk, al, prog, al.nspill)
        progs[name] = prog
    check_whole(progs, max(8, trials // 20))
    print("all kernels agree with the portable integers and the arithmetic modulo q", file=sys.stderr)
    if check_only:
        compare_committed(results)
        return
    write_rust(sys.argv[1], results)
    os.makedirs(MAP_DIR, exist_ok=True)
    for fname, text in proof_maps(results).items():
        open(os.path.join(MAP_DIR, fname), "w", newline="\n").write(text)


if __name__ == "__main__":
    main()
