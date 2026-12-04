#!/usr/bin/env python3
"""Generate crates/ic-mldsa/src/avx2_kernels.rs: ML-DSA's number-theoretic
transform, its inverse and the pointwise products on AVX2, eight 32-bit
coefficients to a `ymm` register, each kernel one `asm!` block.

    python scripts/gen_mldsa_avx2.py crates/ic-mldsa/src/avx2_kernels.rs
    python scripts/gen_mldsa_avx2.py --check      # simulate, write nothing, and
                                                  # compare the committed files

# Why assembly

The kernels were AVX2 intrinsics. LLVM moved, spilled and zeroed their values
with whatever instruction it liked, `vmovaps` and `vxorps` among them, which
Intel's list of data-operand-independent timing instructions does not name,
so IronProof's constant-time result on them could only be `unknown`; and a
functional proof needs a map from every emitted instruction to the formula
it computes, which compiled intrinsics do not come with. Here every kernel is
one block of integer-domain AVX2 instructions (`vpaddd`, `vpsubd`, `vpmuldq`,
`vpsubq`, `vpsrlq`, `vpblendd`, `vpunpck*`, `vperm2i128`, `vmovdqu`), values
cross between blocks only through memory the caller provides, and the map is
written beside it. This is the method of `gen_f51x4.py`, whose notes explain
it at more length; the scheduler, register allocator, emitter and simulator
are `gen_nist_ifma.py`'s, extended there with the AVX2 instructions on 32-bit
lanes (`AVX2_LAT`) in a way that leaves that script's and `gen_f51x4.py`'s
output unchanged (both scripts' `--check` say so).

# What this does

Each kernel below is the formula `avx2.rs` computed with intrinsics, written
once against an abstract backend, butterfly for butterfly in the same order:

- On `GraphBackend` it builds a graph of single-register instructions. Every
  value is bounded lane by lane by interval arithmetic, from the bounds the
  kernel's inputs are promised (`KERNELS`): a 32-bit lane's signed value, and
  for a 64-bit product or difference its signed value. A 32-bit addition or
  subtraction whose result could leave the signed 32-bit range, or a 64-bit
  one leaving the signed 64-bit range, is refused: nothing is written. The
  graph is scheduled, given `ymm0`-`ymm15` and emitted.
- On `ExactBackend` it is evaluated with the portable code's integer
  semantics: `montgomery_reduce` exactly as `crate::poly` has it, and 32-bit
  sums wrapping as the instructions wrap.
- On `ModBackend` it is evaluated on integers modulo q, a Montgomery product
  being `a b 2^-32 mod q`: what the formula means.

The emitted instructions are run in `gen_nist_ifma.Sim` on random and extreme
inputs (every lane at the bound, at its negative, alternating, zero, random
inside the bound, and for the bit-exactness comparison values past every
bound, where the sums wrap). Every output must equal `ExactBackend`'s bit for
bit, equal `ModBackend`'s modulo q, and lie inside the bound the graph
computed for it. Then the four transforms are run whole, kernel call by
kernel call as `avx2.rs` makes them, and compared bit for bit with an
independent transcription of `crate::poly`'s portable loops. Nothing is
written unless all of it agrees.

That checks the lowering: the Montgomery multiplications on even and odd
lanes, the butterflies, the transpositions and the zeta tables, against the
loops they replace. That the loops compute ML-DSA's transform is checked in
Rust, against schoolbook multiplication (`poly`'s tests), and the scheme
against NIST's ACVP vectors and Wycheproof.

# The Montgomery multiplication

`montgomery_reduce(a b)` is `t = low32(low32(a b) q^-1)` and then
`(a b - t q) >> 32`. `vpmuldq` multiplies the even 32-bit lanes of two
registers into exact signed 64-bit products. So, per pair of lanes, `a b` is
formed exactly (the odd lanes after `vpsrlq` by 32 brings them down), `t` is
the low half of `vpmuldq` of that product with `q^-1` (or, for a fixed zeta,
of `a` with `low32(zeta q^-1)`, the same 32 bits, the companion read from the
table), `t q` is `vpmuldq` again, their difference is exact, and its high
half is the result: `vpsrlq` brings the even lanes' down and `vpblendd`
takes the odd lanes' where they are. Every intermediate is exact in 64 bits,
so the result is the portable code's integer, not merely congruent to it.
The intrinsics formed `t` with `vpmulld`; this forms the same 32 bits with
`vpmuldq`, one instruction for every product.

# Layout

As `avx2.rs` documents: the first three layers of the forward transform (the
last three of the inverse) pair whole registers 128, 64 and 32 coefficients
apart, eight registers `i, i + 4, .., i + 28` at a time; the other five pair
coefficients inside a block of eight registers, the last three of them on
the block transposed as an 8 by 8 matrix of 32-bit words so that each lane
of a register is a different butterfly with its own zeta. The block kernels
are one block of code for all four blocks: each takes its block's zeta table
(`*_ZETAS[b]`, generated here and checked in Rust against the tables the
intrinsics derive from `poly::ZETAS`), so no zeta is indexed at run time.
The loops over groups and blocks are in Rust: each `asm!` block is
straight-line, and one proof of it covers every call. The products are one
block over the whole polynomial each, and every kernel holds `q` (and the
products `q^-1`) in a register (`creg`) rather than reading it from the
table at each use: as four calls of a quarter with those as memory operands,
the products took 1.15 to 1.3 times as long as the intrinsics, timed in one
process; as they are, the same, and the transforms the same either way.

# The proof maps

`scripts/mldsa_avx2_proof_map/<kernel>.json` is, per kernel, what IronProof's
functional targets need: the scheduled graph; what each node means (tags
below); the instruction and register that define each node; every `vpmuldq`
with the nodes it multiplies (`muls`); the input and output vectors with the
coefficient each lane holds and the bounds assumed and proved; the constant
table and, for a block kernel, the four zeta tables; and the text. Tags:
`Z<n>.a` is the operand of Montgomery multiplication `n` (`.z`, `.zo`, `.zq`,
`.zqo` its zeta's lanes, even and odd, and their companions; `.b` the other
operand of a product of two variables), `.ao`, `.bo` the odd lanes brought
down, `.pe`, `.po` the products, `.te`, `.to` the products whose low halves
are `t`, `.qe`, `.qo` `t q`, `.de`, `.do` the differences, `.se` the even
differences shifted down and `.r` the result, `montgomery_reduce` of the
product in every lane; `B<n>.x`, `.y` the inputs of butterfly `n` and `.s`,
`.d` its outputs (`s = x + r`, `d = x - r` with `r = Z.r` for a forward
butterfly, `s = x + y`, `d = Z.r` of `x - y` for an inverse one); `T<n>.i<k>`,
`.o<k>` the input and output registers of transposition `n`; `A<n>.s` an
accumulation's sum. `--check` fails if the Rust file or a map differs from
what this would write.
"""

import json
import os
import random
import sys
import textwrap

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_nist_ifma as G  # noqa: E402

M32 = G.M32
M64 = G.M64
I32 = (-(1 << 31), (1 << 31) - 1)
I64 = G.I64
NW = 8  # 32-bit lanes per register
N = 256
Q = 8_380_417
s32 = G.s32


def compute_qinv():
    inv = Q
    for _ in range(6):
        inv = (inv * (2 - Q * inv)) & M32
    return s32(inv)


QINV = compute_qinv()
assert QINV == 58_728_449 and (Q * QINV) & M32 == 1
# 2^64 / 256 mod q: the inverse transform's scaling, as `poly` has it.
INV_SCALE = 41_978
assert INV_SCALE == (pow(2, 64, Q) * pow(256, -1, Q)) % Q
RINV = pow(2, -32, Q)


def compute_zetas():
    """`poly::ZETAS`: 1753^bitrev8(i) 2^32 mod q, centred."""
    out = []
    for i in range(N):
        rev = int(f"{i:08b}"[::-1], 2)
        m = pow(1753, rev, Q) * (2**32 % Q) % Q
        out.append(m - Q if m > Q // 2 else m)
    return out


ZETAS = compute_zetas()
assert ZETAS[1:6] == [25847, -2608894, -518909, 237124, -777960]


def qinv_of(z):
    return s32(z * QINV)


def montgomery_reduce(a):
    """`poly::montgomery_reduce`, for any `a` the product of two i32s."""
    t = s32(s32(a) * QINV)
    return s32((a - t * Q) >> 32)


def fit32(iv, what):
    if not (I32[0] <= iv[0] <= iv[1] <= I32[1]):
        raise AssertionError(f"{what}: {iv} leaves the signed 32-bit range")
    return iv


def fit64(iv, what):
    if not (I64[0] <= iv[0] <= iv[1] <= I64[1]):
        raise AssertionError(f"{what}: {iv} leaves the signed 64-bit range")
    return iv


def dwords_of(words4):
    return [s32(x) for x in G.dwords(words4)]


def words_of(d8):
    return [G.s64(w) for w in G.words([x & M32 for x in d8])]


# ---------------------------------------------------------------------------
# The zeta tables of the block kernels
# ---------------------------------------------------------------------------

# A block's entries in the order its kernel uses them: the two zetas of its
# 16-apart layer and the four of its 8-apart layer, each the same in every
# lane, then the seven per-lane tables of the transposed layers (one for the
# four-apart layer, two for two apart, four for one apart). A broadcast entry
# is two vectors, the zeta and its companion `zeta q^-1 mod 2^32`; a per-lane
# entry four: the zetas, the zetas of the odd lanes moved down to the even
# ones (as `vpsrlq` by 32 would leave them, the odd lanes zero), and the same
# two of the companions. Lane `i` of a per-lane entry is the block's original
# register `i`.
ENTRIES = [("z16", 0), ("z16", 1)] + [("z8", q) for q in range(4)] + [("lanes", t) for t in range(7)]


def entry_zetas(b, inverse, kind, k):
    """The eight lane zetas of entry `(kind, k)` of block `b`, as `avx2.rs`'s
    `block_tables` defined them."""
    if kind == "z16":
        g = 2 * b + k
        return [-ZETAS[15 - g] if inverse else ZETAS[8 + g]] * NW
    if kind == "z8":
        g = 4 * b + k
        return [-ZETAS[31 - g] if inverse else ZETAS[16 + g]] * NW
    base, per, which = [(32, 1, 0), (64, 2, 0), (64, 2, 1), (128, 4, 0), (128, 4, 1),
                        (128, 4, 2), (128, 4, 3)][k]
    out = []
    for i in range(NW):
        g = per * (8 * b + i) + which
        out.append(-ZETAS[2 * base - 1 - g] if inverse else ZETAS[base + g])
    return out


def odd_down(d):
    return [d[i + 1] if i % 2 == 0 else 0 for i in range(NW)]


def table_layout():
    """`(kind, k) -> (byte offset, vectors)`, and the table's length in
    32-bit words."""
    off = 0
    lay = {}
    for kind, k in ENTRIES:
        nv = 4 if kind == "lanes" else 2
        lay[(kind, k)] = (off, nv)
        off += 32 * nv
    return lay, off // 4


def table_words(b, inverse):
    """Block `b`'s table, as 32-bit words."""
    out = []
    for kind, k in ENTRIES:
        z = entry_zetas(b, inverse, kind, k)
        zq = [qinv_of(x) for x in z]
        out += z + odd_down(z) + zq + odd_down(zq) if kind == "lanes" else z + zq
    return out


TABLES = {inv: [table_words(b, inv) for b in range(4)] for inv in (False, True)}


# ---------------------------------------------------------------------------
# Backends
# ---------------------------------------------------------------------------


class Zeta:
    """A zeta operand: per backend, what a Montgomery multiplication by it
    needs."""

    def __init__(self, **kw):
        self.__dict__.update(kw)


class GraphBackend:
    """Vectors as graph nodes. A node's bounds are `(d, q)`: `d` the eight
    32-bit lanes' signed intervals, `q` the four 64-bit lanes' where the
    value is a 64-bit quantity, else None."""

    def __init__(self, g, spec, table_inverse=None):
        self.g = g
        self.spec = spec
        self.table_inverse = table_inverse
        self.cv = {}
        self.tags = {}
        self.counts = {}
        self.inputs = []  # (base, off, node)

    # -- naming, for the proof maps; the graph is the same without it
    def tag(self, n, t):
        self.tags.setdefault(n.id, []).append(t)

    def next(self, k):
        n = self.counts.get(k, 0)
        self.counts[k] = n + 1
        return n

    # -- instructions
    def _new(self, op, args, imm=None, d=None, q=None):
        return self.g._new(op, args, imm=imm, bounds=(d, q))

    @staticmethod
    def _lo_hi(q):
        """The 32-bit lanes of 64-bit values bounded by `q`."""
        d = []
        for iv in q:
            d.append(iv if I32[0] <= iv[0] and iv[1] <= I32[1] else I32)
            d.append((iv[0] >> 32, iv[1] >> 32))
        return d

    def cvec(self, d8):
        key = tuple(d8)
        if key not in self.cv:
            w = tuple(words_of(d8))
            self.cv[key] = self.g._new("cvec", [], imm=w, bounds=([(x, x) for x in d8], [(x, x) for x in w]))
        return self.cv[key]

    def creg(self, d8):
        """A constant vector held in a register, loaded once per kernel."""
        key = ("reg",) + tuple(d8)
        if key not in self.cv:
            c = self.cvec(d8)
            self.cv[key] = self.g._new("ldc", [c], bounds=c.bounds)
        return self.cv[key]

    def add32(self, a, b):
        return self._new("add32", [a, b], d=[fit32((x[0] + y[0], x[1] + y[1]), "vpaddd")
                                            for x, y in zip(a.bounds[0], b.bounds[0])])

    def sub32(self, a, b):
        return self._new("sub32", [a, b], d=[fit32((x[0] - y[1], x[1] - y[0]), "vpsubd")
                                            for x, y in zip(a.bounds[0], b.bounds[0])])

    def muldq(self, a, b):
        q = []
        for l in range(4):
            x, y = a.bounds[0][2 * l], b.bounds[0][2 * l]
            ps = [x[0] * y[0], x[0] * y[1], x[1] * y[0], x[1] * y[1]]
            q.append(fit64((min(ps), max(ps)), "vpmuldq"))
        return self._new("muldq", [a, b], d=self._lo_hi(q), q=q)

    def subq(self, a, b):
        q = [fit64((x[0] - y[1], x[1] - y[0]), "vpsubq") for x, y in zip(a.bounds[1], b.bounds[1])]
        return self._new("sub", [a, b], d=self._lo_hi(q), q=q)

    def srlq(self, a, k):
        assert k == 32
        d = []
        for l in range(4):
            d += [a.bounds[0][2 * l + 1], (0, 0)]
        return self._new("srlq", [a], imm=k, d=d)

    def blendd(self, a, b, imm):
        return self._new("blendd", [a, b], imm=imm,
                         d=[b.bounds[0][i] if imm >> i & 1 else a.bounds[0][i] for i in range(NW)])

    def shuffle(self, op, a, b, imm=None):
        return self._new(op, [a, b], imm=imm, d=G.AVX2_SHUFFLES[op](a.bounds[0], b.bounds[0], imm))

    # -- the rounding kernels' instructions (`ROUND_KERNELS`)
    def c(self, v):
        """`v` in every lane, from the constant table."""
        return self.cvec([v] * NW)

    def cr(self, v):
        """`v` in every lane, held in a register."""
        return self.creg([v] * NW)

    def srad(self, a, k):
        return self._new("srad", [a], imm=k, d=[(x[0] >> k, x[1] >> k) for x in a.bounds[0]])

    def srld(self, a, k):
        # Only ever applied to a value known non-negative, or by 31 to read a sign.
        d = []
        for x in a.bounds[0]:
            d.append((x[0] >> k, x[1] >> k) if x[0] >= 0 else (0, M32 >> k))
        return self._new("srld", [a], imm=k, d=d)

    def slld(self, a, k):
        return self._new("slld", [a], imm=k, d=[fit32((x[0] << k, x[1] << k), "vpslld")
                                               for x in a.bounds[0]])

    def mulld(self, a, b):
        d = []
        for x, y in zip(a.bounds[0], b.bounds[0]):
            ps = [x[0] * y[0], x[0] * y[1], x[1] * y[0], x[1] * y[1]]
            d.append(fit32((min(ps), max(ps)), "vpmulld"))
        return self._new("mulld", [a, b], d=d)

    @staticmethod
    def _and_iv(x, y):
        """`x & y`: in `[0, h]` if either is non-negative with `h` its top."""
        tops = [v[1] for v in (x, y) if v[0] >= 0]
        return (0, min(tops)) if tops else I32

    @staticmethod
    def _or_iv(x, y):
        if x[0] >= 0 and y[0] >= 0:
            return (0, (1 << max(x[1], y[1]).bit_length()) - 1)
        return I32

    def pand(self, a, b):
        return self._new("pand", [a, b], d=[self._and_iv(x, y) for x, y in zip(a.bounds[0], b.bounds[0])])

    def pandn(self, a, b):
        """`~a & b`."""
        return self._new("pandn", [a, b], d=[self._and_iv(I32, y) for y in b.bounds[0]])

    def por(self, a, b):
        return self._new("por", [a, b], d=[self._or_iv(x, y) for x, y in zip(a.bounds[0], b.bounds[0])])

    def pxor(self, a, b):
        return self._new("pxor", [a, b], d=[self._or_iv(x, y) for x, y in zip(a.bounds[0], b.bounds[0])])

    def tighten(self, n, d):
        """Replace `n`'s lane bounds by `d`, computed exactly by case analysis
        on the value (`exact_*` below) where interval arithmetic, which
        forgets that two operands are the same value, is looser. Each must
        lie inside the interval bound it replaces."""
        for (lo, hi), iv in zip(d, n.bounds[0]):
            assert iv[0] <= lo <= hi <= iv[1], (d, n.bounds[0])
        n.bounds = (list(d), None)
        return n

    # -- the formula's operations
    def inp(self, base, off):
        lo, hi = self.spec["in"][base]
        d = [(lo, hi)] * NW
        if base in self.spec["inplace"]:
            n = self._new("ld", [], imm=(base, off), d=d)
        else:
            n = self.g.load(base, off, (d, None))
        self.inputs.append((base, off, n))
        return n

    def out(self, base, off, v):
        self.g.output(base, off, v)

    def bzeta(self, z):
        """A zeta in every lane, from the constant table."""
        return Zeta(z=self.cvec([z] * NW), zo=None, zq=self.cvec([qinv_of(z)] * NW), zqo=None)

    def tzeta(self, kind, k):
        """Entry `(kind, k)` of the block's zeta table, at `z`; bounded by the
        union of the four blocks' values."""
        off, nv = table_layout()[0][(kind, k)]
        vecs = []
        for v in range(nv):
            d = []
            for i in range(NW):
                xs = [TABLES[self.table_inverse][b][off // 4 + 8 * v + i] for b in range(4)]
                d.append((min(xs), max(xs)))
            vecs.append(self.g.load("z", off + 32 * v, (d, None)))
        if nv == 2:
            return Zeta(z=vecs[0], zo=None, zq=vecs[1], zqo=None)
        return Zeta(z=vecs[0], zo=vecs[1], zq=vecs[2], zqo=vecs[3])

    def _finish(self, n, pe, po, te, to):
        g = self
        qv = self.creg([Q] * NW)
        qe = g.muldq(te, qv)
        qo = g.muldq(to, qv)
        de = g.subq(pe, qe)
        do = g.subq(po, qo)
        se = g.srlq(de, 32)
        r = g.blendd(se, do, 0xAA)
        for x, t in ((pe, "pe"), (po, "po"), (te, "te"), (to, "to"), (qe, "qe"), (qo, "qo"),
                     (de, "de"), (do, "do"), (se, "se"), (r, "r")):
            self.tag(x, f"Z{n}.{t}")
        return r

    def mul_zeta(self, a, z):
        n = self.next("Z")
        ao = self.srlq(a, 32)
        zo = z.zo if z.zo is not None else z.z
        zqo = z.zqo if z.zqo is not None else z.zq
        te = self.muldq(a, z.zq)
        to = self.muldq(ao, zqo)
        pe = self.muldq(a, z.z)
        po = self.muldq(ao, zo)
        self.tag(a, f"Z{n}.a")
        self.tag(ao, f"Z{n}.ao")
        self.tag(z.z, f"Z{n}.z")
        self.tag(z.zq, f"Z{n}.zq")
        if z.zo is not None:
            self.tag(z.zo, f"Z{n}.zo")
            self.tag(z.zqo, f"Z{n}.zqo")
        return self._finish(n, pe, po, te, to)

    def mont(self, a, b):
        n = self.next("Z")
        ao = self.srlq(a, 32)
        bo = self.srlq(b, 32)
        pe = self.muldq(a, b)
        po = self.muldq(ao, bo)
        qinv = self.creg([QINV] * NW)
        te = self.muldq(pe, qinv)
        to = self.muldq(po, qinv)
        for x, t in ((a, "a"), (b, "b"), (ao, "ao"), (bo, "bo")):
            self.tag(x, f"Z{n}.{t}")
        return self._finish(n, pe, po, te, to)

    def add(self, a, b):
        return self.add32(a, b)

    def sub(self, a, b):
        return self.sub32(a, b)

    def accumulate(self, acc, r):
        s = self.add32(acc, r)
        self.tag(s, f"A{self.next('A')}.s")
        return s

    def butterfly(self, kind, x, y, s, d):
        n = self.next("B")
        for v, t in ((x, "x"), (y, "y"), (s, "s"), (d, "d")):
            self.tag(v, f"B{n}.{t}")

    def transpose(self, x):
        n = self.next("T")
        for k, v in enumerate(x):
            self.tag(v, f"T{n}.i{k}")
        sh = self.shuffle
        t = []
        for k in range(0, 8, 2):
            t += [sh("unpckl32", x[k], x[k + 1]), sh("unpckh32", x[k], x[k + 1])]
        u = []
        for k in (0, 4):
            u += [sh("unpckl64", t[k], t[k + 2]), sh("unpckh64", t[k], t[k + 2]),
                  sh("unpckl64", t[k + 1], t[k + 3]), sh("unpckh64", t[k + 1], t[k + 3])]
        out = [sh("perm2i128", u[k], u[k + 4], 0x20) for k in range(4)]
        out += [sh("perm2i128", u[k], u[k + 4], 0x31) for k in range(4)]
        for k, v in enumerate(out):
            self.tag(v, f"T{n}.o{k}")
        return out


class ExactBackend:
    """Vectors as eight signed 32-bit integers, with the portable code's
    semantics: 32-bit sums wrap, as the instructions' do."""

    def __init__(self, mem, table=None):
        self.mem = mem
        self.table = table
        self.out_ = {}

    def inp(self, base, off):
        return list(self.mem[(base, off)])

    def out(self, base, off, v):
        self.out_[(base, off)] = list(v)

    def bzeta(self, z):
        return [z] * NW

    def tzeta(self, kind, k):
        off, _ = table_layout()[0][(kind, k)]
        return self.table[off // 4:off // 4 + NW]

    def mul_zeta(self, a, z):
        return [montgomery_reduce(x * y) for x, y in zip(a, z)]

    def mont(self, a, b):
        return [montgomery_reduce(x * y) for x, y in zip(a, b)]

    def add(self, a, b):
        return [s32(x + y) for x, y in zip(a, b)]

    def sub(self, a, b):
        return [s32(x - y) for x, y in zip(a, b)]

    def accumulate(self, acc, r):
        return self.add(acc, r)

    def butterfly(self, *_):
        pass

    @staticmethod
    def transpose(x):
        return [[x[i][j] for i in range(NW)] for j in range(NW)]

    # -- the rounding kernels, lane by lane as the instructions compute
    def c(self, v):
        return [v] * NW

    cr = c

    def srad(self, a, k):
        return [s32(x) >> k for x in a]

    def srld(self, a, k):
        return [s32((x & M32) >> k) for x in a]

    def slld(self, a, k):
        return [s32(x << k) for x in a]

    def mulld(self, a, b):
        return [s32(x * y) for x, y in zip(a, b)]

    def pand(self, a, b):
        return [s32(x & y) for x, y in zip(a, b)]

    def pandn(self, a, b):
        return [s32(~x & y) for x, y in zip(a, b)]

    def por(self, a, b):
        return [s32(x | y) for x, y in zip(a, b)]

    def pxor(self, a, b):
        return [s32(x ^ y) for x, y in zip(a, b)]

    def tighten(self, n, d):
        return n

    def tag(self, n, t):
        pass

    def next(self, k):
        return 0


class ModBackend(ExactBackend):
    """Vectors as eight integers modulo q: what the formula means."""

    def inp(self, base, off):
        return [x % Q for x in self.mem[(base, off)]]

    def out(self, base, off, v):
        self.out_[(base, off)] = [x % Q for x in v]

    def mul_zeta(self, a, z):
        return [x * y * RINV % Q for x, y in zip(a, z)]

    mont = mul_zeta

    def add(self, a, b):
        return [(x + y) % Q for x, y in zip(a, b)]

    def sub(self, a, b):
        return [(x - y) % Q for x, y in zip(a, b)]


# ---------------------------------------------------------------------------
# The formulas, as `avx2.rs` wrote them
# ---------------------------------------------------------------------------


def ct(bk, x, i, j, z):
    """The forward butterfly on registers `x[i]` and `x[j]`."""
    xi, xj = x[i], x[j]
    t = bk.mul_zeta(xj, z)
    x[j] = bk.sub(xi, t)
    x[i] = bk.add(xi, t)
    bk.butterfly("ct", xi, xj, x[i], x[j])


def gs(bk, x, i, j, z):
    """The inverse butterfly on registers `x[i]` and `x[j]`, `z` negated."""
    xi, xj = x[i], x[j]
    x[i] = bk.add(xi, xj)
    x[j] = bk.mul_zeta(bk.sub(xi, xj), z)
    bk.butterfly("gs", xi, xj, x[i], x[j])


def k_ntt_top(bk):
    """The forward transform's layers pairing coefficients 128, 64 and 32
    apart, on one of its four register groups: for `ntt` in `avx2.rs`, which
    calls it with `a` at coefficient `8 i`, `i < 4`. Register `m` of the
    group, coefficients `32 m ..` from `a`, is the polynomial's register
    `i + 4 m`; the transformed group is stored back over it."""
    x = [bk.inp("a", 128 * m) for m in range(8)]
    z1 = bk.bzeta(ZETAS[1])
    z2 = [bk.bzeta(ZETAS[2]), bk.bzeta(ZETAS[3])]
    z4 = [bk.bzeta(ZETAS[4 + k]) for k in range(4)]
    for k in range(4):
        ct(bk, x, k, k + 4, z1)
    for i, j, z in ((0, 2, 0), (1, 3, 0), (4, 6, 1), (5, 7, 1)):
        ct(bk, x, i, j, z2[z])
    for k in range(4):
        ct(bk, x, 2 * k, 2 * k + 1, z4[k])
    for m in range(8):
        bk.out("a", 128 * m, x[m])


def k_ntt_bottom(bk):
    """The forward transform's other five layers, on one block of 64
    coefficients at `a`, with that block's table (`NTT_ZETAS[b]`) at `z`:
    for `ntt` in `avx2.rs`, after `ntt_top`. The 16-apart and 8-apart
    layers pair registers; the last three run on the block transposed, and
    the block is transposed back before it is stored over its input."""
    x = [bk.inp("a", 32 * j) for j in range(8)]
    z16 = [bk.tzeta("z16", h) for h in range(2)]
    for i, j, h in ((0, 2, 0), (1, 3, 0), (4, 6, 1), (5, 7, 1)):
        ct(bk, x, i, j, z16[h])
    z8 = [bk.tzeta("z8", q) for q in range(4)]
    for q in range(4):
        ct(bk, x, 2 * q, 2 * q + 1, z8[q])
    x = bk.transpose(x)
    t = bk.tzeta("lanes", 0)
    for k in range(4):
        ct(bk, x, k, k + 4, t)
    t = [bk.tzeta("lanes", 1), bk.tzeta("lanes", 2)]
    for i, j, h in ((0, 2, 0), (1, 3, 0), (4, 6, 1), (5, 7, 1)):
        ct(bk, x, i, j, t[h])
    t = [bk.tzeta("lanes", 3 + k) for k in range(4)]
    for k in range(4):
        ct(bk, x, 2 * k, 2 * k + 1, t[k])
    x = bk.transpose(x)
    for j in range(8):
        bk.out("a", 32 * j, x[j])


def k_inv_ntt_bottom(bk):
    """The inverse transform's first five layers, on one block of 64
    coefficients at `a`, with that block's table (`INV_NTT_ZETAS[b]`) at
    `z`: for `inv_ntt` in `avx2.rs`. The forward block in reverse: the
    transposed layers (one, two and four apart) first, then 8 and 16
    apart."""
    x = [bk.inp("a", 32 * j) for j in range(8)]
    x = bk.transpose(x)
    t = [bk.tzeta("lanes", 3 + k) for k in range(4)]
    for k in range(4):
        gs(bk, x, 2 * k, 2 * k + 1, t[k])
    t = [bk.tzeta("lanes", 1), bk.tzeta("lanes", 2)]
    for i, j, h in ((0, 2, 0), (1, 3, 0), (4, 6, 1), (5, 7, 1)):
        gs(bk, x, i, j, t[h])
    t = bk.tzeta("lanes", 0)
    for k in range(4):
        gs(bk, x, k, k + 4, t)
    x = bk.transpose(x)
    z8 = [bk.tzeta("z8", q) for q in range(4)]
    for q in range(4):
        gs(bk, x, 2 * q, 2 * q + 1, z8[q])
    z16 = [bk.tzeta("z16", h) for h in range(2)]
    for i, j, h in ((0, 2, 0), (1, 3, 0), (4, 6, 1), (5, 7, 1)):
        gs(bk, x, i, j, z16[h])
    for j in range(8):
        bk.out("a", 32 * j, x[j])


def k_inv_ntt_top(bk):
    """The inverse transform's last three layers, pairing coefficients 32,
    64 and 128 apart, and the scaling by `2^64 / 256 mod q`, on one of four
    register groups: for `inv_ntt` in `avx2.rs`, after `inv_ntt_bottom`,
    with `a` at coefficient `8 i`, `i < 4`, registers as in `ntt_top`."""
    x = [bk.inp("a", 128 * m) for m in range(8)]
    z4 = [bk.bzeta(-ZETAS[7 - k]) for k in range(4)]
    z2 = [bk.bzeta(-ZETAS[3]), bk.bzeta(-ZETAS[2])]
    z1 = bk.bzeta(-ZETAS[1])
    f = bk.bzeta(INV_SCALE)
    for k in range(4):
        gs(bk, x, 2 * k, 2 * k + 1, z4[k])
    for i, j, z in ((0, 2, 0), (1, 3, 0), (4, 6, 1), (5, 7, 1)):
        gs(bk, x, i, j, z2[z])
    for k in range(4):
        gs(bk, x, k, k + 4, z1)
    for m in range(8):
        bk.out("a", 128 * m, bk.mul_zeta(x[m], f))


def k_pointwise(bk):
    """`o = a o b`, `montgomery_reduce(a b)` in every coefficient: for
    `pointwise` in `avx2.rs`, the whole polynomials in one call."""
    for r in range(32):
        bk.out("o", 32 * r, bk.mont(bk.inp("a", 32 * r), bk.inp("b", 32 * r)))


def k_pointwise_acc(bk):
    """`o += a o b`: for `pointwise_acc` in `avx2.rs`, the whole polynomials
    in one call."""
    for r in range(32):
        acc = bk.inp("o", 32 * r)
        bk.out("o", 32 * r, bk.accumulate(acc, bk.mont(bk.inp("a", 32 * r), bk.inp("b", 32 * r))))


QM = Q - 1
# The bounds the kernels' inputs are promised, for the functional proofs: the
# forward transform's input below q in magnitude, the inverse's (pointwise
# products, reduced) likewise, the products' operands below 9q (what a
# forward transform's output keeps) and an accumulator's below 8q (seven
# products, ML-DSA-87's l, each below q). That last bound holds across a row
# by an argued induction, which nothing checks: one `pointwise_acc` is proved
# for an accumulator inside +-8q, and its output (up to +-72558059) is not
# inside +-8q again. Every caller starts at zero and makes l <= 7 calls, each
# adding a product bounded by 5514723, so the accumulator stays within
# 6 * 5514723 before a call and 7 * 5514723 = 38603061 < 8q after the last
# (docs/CONSTANT_TIME.md, "ML-DSA on AVX2"). The block kernels' inputs are the
# outputs of the kernels before them, bounded below by what the graph proves.
# The integers are the portable code's on every input, these bounds or not:
# past them a sum wraps, in the portable code as in the instructions.
KERNELS = [
    # name, function, spec, zeta table (None, forward, inverse)
    ("ntt_top", k_ntt_top, {"in": {"a": (-QM, QM)}, "inplace": ("a",)}, None),
    ("ntt_bottom", k_ntt_bottom, {"in": {"a": "ntt_top"}, "inplace": ("a",)}, False),
    ("inv_ntt_bottom", k_inv_ntt_bottom, {"in": {"a": (-QM, QM)}, "inplace": ("a",)}, True),
    ("inv_ntt_top", k_inv_ntt_top, {"in": {"a": "inv_ntt_bottom"}, "inplace": ("a",)}, None),
    ("pointwise", k_pointwise, {"in": {"a": (-9 * Q + 1, 9 * Q - 1), "b": (-9 * Q + 1, 9 * Q - 1)},
                                "inplace": ()}, None),
    ("pointwise_acc", k_pointwise_acc, {"in": {"a": (-9 * Q + 1, 9 * Q - 1), "b": (-9 * Q + 1, 9 * Q - 1),
                                               "o": (-8 * Q, 8 * Q)}, "inplace": ("o",)}, None),
]


# ---------------------------------------------------------------------------
# The rounding kernels: what signing does with the products, eight lanes at
# a time
# ---------------------------------------------------------------------------
#
# Signing rounds and bounds every polynomial of every attempt: `reduce32`
# before each inverse transform, `caddq` and `Decompose` (FIPS 204
# Algorithm 36) on `w` for `w1`, `reduce32` and the bound check on
# `z = y + c s1`, `Decompose` and the bound check on `w - c s2`, and on the
# attempt that passes those, `reduce32`, the bound check and `MakeHint`
# (Algorithm 39) on `c t0`. In `crate::rounding` each is a scalar loop, and
# together they took more than half of an attempt. These kernels are the
# same integers as those loops, lane for lane: each step below is the
# portable code's own expression (`reduce32`, `caddq`, `reduce_q`,
# `decompose`, `exceeds`, `make_hint`), with its multiplications as
# `vpmulld` and its sign masks as `vpsrad` by 31.
#
# Bounds. Interval arithmetic forgets that the two operands of
# `x + ((x >> 31) & q)` are one value, so where a step is a conditional
# addition or subtraction, or `reduce32`'s `x - ((x + 2^22) >> 23) q`, its
# result's bound is computed exactly instead, by splitting the input interval
# where the condition (or `t`) changes, and the graph's looser bound is
# replaced by that (`tighten`; `exact_*` here). That is what shows `reduce32`
# leaves what `pointwise_acc` produces inside the inverse transform's input
# bound, and `caddq . reduce32` and `reduce_q` land in `[0, q)`.
#
# Checks. A bound check is `x = (k - v) | (v + k)` with `k = bound - 1`:
# negative exactly when `|v| >= bound`, as `Poly::exceeds` decides for any
# `v` past which neither expression overflows. A kernel ORs every `x` into
# one register and that into its flag vector `f`, so `f` has a lane below
# zero when any coefficient failed, and says nothing of which; the caller
# reads it once an attempt has been checked whole. The hint is `0` or `1` in
# each lane, `high(b + a) != high(b)` (Algorithm 39 with `z = -a` and
# `r = b + a`, as `scheme.rs` calls it).
#
# Tags (`ROUND_TAGS`): `R<n>.x`, `.t`, `.r` the input, quotient and result of
# a `reduce32`; `N<n>.r` the result of `caddq`; `M<n>.x`, `.r` the input and
# result of a `reduce_q`; `D<n>.r1`, `.r0` the parts of a `Decompose` of
# `M<n>.r`; `C<n>.v`, `.x` a checked value and its violation word; `F.s` the
# flags accumulated, `F.o` the flag vector stored; `H<n>.h` a hint.

M23 = (1 << 23) - 1


def exact_reduce32(iv):
    """The exact range of `x - ((x + 2^22) >> 23) q` over `x` in `iv`."""
    lo, hi = iv
    out = []
    for t in range((lo + (1 << 22)) >> 23, ((hi + (1 << 22)) >> 23) + 1):
        a = max(lo, (t << 23) - (1 << 22))
        b = min(hi, ((t + 1) << 23) - (1 << 22) - 1)
        out.append((a - t * Q, b - t * Q))
    return (min(x[0] for x in out), max(x[1] for x in out))


def exact_cond(iv, at, c):
    """The exact range of `x - c` where `x >= at`, `x` elsewhere, over `x` in
    `iv` (`c` negative adds)."""
    lo, hi = iv
    parts = []
    if lo < at:
        parts.append((lo, min(hi, at - 1)))
    if hi >= at:
        parts.append((max(lo, at) - c, hi - c))
    return (min(p[0] for p in parts), max(p[1] for p in parts))


def r_reduce32(bk, x):
    """`poly::reduce32`: `x - ((x + 2^22) >> 23) q`."""
    n = bk.next("R")
    t = bk.srad(bk.add(x, bk.c(1 << 22)), 23)
    r = bk.sub(x, bk.mulld(t, bk.cr(Q)))
    if isinstance(bk, GraphBackend):
        bk.tighten(r, [exact_reduce32(iv) for iv in x.bounds[0]])
    for v, tg in ((x, "x"), (t, "t"), (r, "r")):
        bk.tag(v, f"R{n}.{tg}")
    return r


def r_cadd_neg(bk, x):
    """`x + ((x >> 31) & q)`: `poly::caddq`, and `reduce_q`'s first fold."""
    r = bk.add(x, bk.pand(bk.srad(x, 31), bk.cr(Q)))
    if isinstance(bk, GraphBackend):
        bk.tighten(r, [_cadd_iv(iv) for iv in x.bounds[0]])
    return r


def _cadd_iv(iv):
    lo, hi = iv
    parts = []
    if lo < 0:
        parts.append((lo + Q, min(hi, -1) + Q))
    if hi >= 0:
        parts.append((max(lo, 0), hi))
    return (min(p[0] for p in parts), max(p[1] for p in parts))


def r_caddq(bk, x):
    r = r_cadd_neg(bk, x)
    bk.tag(r, f"N{bk.next('N')}.r")
    return r


def r_reduce_q(bk, x):
    """`rounding::reduce_q`: `x mod q` in `[0, q)` for every `i32`."""
    n = bk.next("M")
    r = bk.add(bk.pand(x, bk.c(M23)), bk.mulld(bk.srad(x, 23), bk.c((1 << 13) - 1)))
    r = r_cadd_neg(bk, r)
    r2 = bk.sub(r, bk.pandn(bk.srad(bk.sub(r, bk.cr(Q)), 31), bk.cr(Q)))
    if isinstance(bk, GraphBackend):
        bk.tighten(r2, [exact_cond(iv, Q, Q) for iv in r.bounds[0]])
    bk.tag(x, f"M{n}.x")
    bk.tag(r2, f"M{n}.r")
    return r2, n


def r_decompose(bk, x, gamma2, want_r0=True):
    """`rounding::decompose`, constant-time form, for `gamma2` (q-1)/32 or
    (q-1)/88: `(r1, r0)`, `r0` only if asked."""
    r, n = r_reduce_q(bk, x)
    a = bk.srad(bk.add(r, bk.c(127)), 7)
    if gamma2 == GAMMA2_32:
        r1 = bk.pand(bk.srad(bk.add(bk.mulld(a, bk.c(1025)), bk.c(1 << 21)), 22), bk.c(15))
    else:
        r1 = bk.srad(bk.add(bk.mulld(a, bk.c(11275)), bk.c(1 << 23)), 24)
        r1 = bk.pxor(r1, bk.pand(bk.srad(bk.sub(bk.c(43), r1), 31), r1))
    bk.tag(r1, f"D{n}.r1")
    if not want_r0:
        return r1, None
    r0 = bk.sub(r, bk.mulld(r1, bk.c(2 * gamma2)))
    half = (Q - 1) // 2
    r0c = bk.sub(r0, bk.pand(bk.srad(bk.sub(bk.c(half), r0), 31), bk.cr(Q)))
    if isinstance(bk, GraphBackend):
        bk.tighten(r0c, [exact_cond(iv, half + 1, Q) for iv in r0.bounds[0]])
    bk.tag(r0c, f"D{n}.r0")
    return r1, r0c


def r_violation(bk, v, k):
    """Negative in a lane exactly when `|v| > k` there."""
    n = bk.next("C")
    x = bk.por(bk.sub(k, v), bk.add(v, k))
    bk.tag(v, f"C{n}.v")
    bk.tag(x, f"C{n}.x")
    return x


def r_flags(bk, acc, x):
    s = x if acc is None else bk.por(acc, x)
    bk.tag(s, "F.s")
    return s


def r_flags_out(bk, acc):
    f = bk.por(bk.inp("f", 0), acc)
    bk.tag(f, "F.o")
    bk.out("f", 0, f)


GAMMA2_32 = (Q - 1) // 32
GAMMA2_88 = (Q - 1) // 88


def k_reduce(bk):
    """`a = reduce32(a)` in place, every coefficient: for `Poly::reduce`,
    before each inverse transform of a sum of products."""
    for r in range(32):
        bk.out("a", 32 * r, r_reduce32(bk, bk.inp("a", 32 * r)))


def make_w1(gamma2):
    def k_w1(bk):
        """`a = caddq(reduce32(a))` in place and `o = HighBits(a)`, every
        coefficient: for `w`, after its inverse transform, as signing
        normalises it and takes `w1`."""
        for r in range(32):
            w = r_caddq(bk, r_reduce32(bk, bk.inp("a", 32 * r)))
            bk.out("a", 32 * r, w)
            r1, _ = r_decompose(bk, w, gamma2, want_r0=False)
            bk.out("o", 32 * r, r1)
    k_w1.__doc__ = k_w1.__doc__.replace("HighBits", f"HighBits_{(Q - 1) // gamma2}")
    return k_w1


def k_z(bk):
    """`o = reduce32(o + a)` in place, every coefficient, and `f |= ` the
    violation of `|o| <= k` (`k` in every lane of the vector at `k`): for
    `z = y + c s1` and its bound check, `k = gamma1 - beta - 1`."""
    k = bk.inp("k", 0)
    acc = None
    for r in range(32):
        z = r_reduce32(bk, bk.add(bk.inp("o", 32 * r), bk.inp("a", 32 * r)))
        bk.out("o", 32 * r, z)
        acc = r_flags(bk, acc, r_violation(bk, z, k))
    r_flags_out(bk, acc)


def make_r0(gamma2):
    def k_r0(bk):
        """`o = o - a` in place, every coefficient, and `f |= ` the violation
        of `|LowBits(o)| <= k` (`k` in every lane of the vector at `k`): for
        `w - c s2` and its bound check, `k = gamma2 - beta - 1`."""
        k = bk.inp("k", 0)
        acc = None
        for r in range(32):
            d = bk.sub(bk.inp("o", 32 * r), bk.inp("a", 32 * r))
            bk.out("o", 32 * r, d)
            _, r0 = r_decompose(bk, d, gamma2)
            acc = r_flags(bk, acc, r_violation(bk, r0, k))
        r_flags_out(bk, acc)
    k_r0.__doc__ = k_r0.__doc__.replace("LowBits", f"LowBits_{(Q - 1) // gamma2}")
    return k_r0


def make_hint(gamma2):
    def k_hint(bk):
        """`o = MakeHint(-a, b + a)`, `0` or `1`, every coefficient, and `f |= `
        the violation of `|reduce32(a)| < gamma2`: for `c t0` (`a`) against
        `w - c s2` (`b`), on an attempt that passed the other checks."""
        k = bk.cr(gamma2 - 1)
        zero = bk.c(0)
        acc = None
        for r in range(32):
            sh = bk.inp("a", 32 * r)
            wp = bk.inp("b", 32 * r)
            acc = r_flags(bk, acc, r_violation(bk, r_reduce32(bk, sh), k))
            h1, _ = r_decompose(bk, bk.add(wp, sh), gamma2, want_r0=False)
            h0, _ = r_decompose(bk, wp, gamma2, want_r0=False)
            x = bk.sub(h1, h0)
            h = bk.srld(bk.por(x, bk.sub(zero, x)), 31)
            bk.tag(h, f"H{bk.next('H')}.h")
            bk.out("o", 32 * r, h)
        r_flags_out(bk, acc)
    k_hint.__doc__ = k_hint.__doc__.replace("MakeHint", f"MakeHint_{(Q - 1) // gamma2}")
    return k_hint


# The portable code, transcribed from `crate::poly` and `crate::rounding`
# independently of the formulas above: what the kernels must equal.

def p_reduce32(a):
    return a - ((a + (1 << 22)) >> 23) * Q


def p_caddq(a):
    return a + ((a >> 31) & Q)


def p_reduce_q(r):
    hi = r >> 23
    lo = r & M23
    r = lo + hi * ((1 << 13) - 1)
    r = r + ((r >> 31) & Q)
    return r - (Q & ~((r - Q) >> 31))


def p_decompose(r, gamma2):
    r = p_reduce_q(r)
    a = (r + 127) >> 7
    if gamma2 == GAMMA2_32:
        r1 = ((a * 1025 + (1 << 21)) >> 22) & 15
    else:
        r1 = (a * 11275 + (1 << 23)) >> 24
        r1 = r1 ^ (((43 - r1) >> 31) & r1)
    r0 = r - r1 * 2 * gamma2
    return r1, r0 - ((((Q - 1) // 2 - r0) >> 31) & Q)


def fips_decompose(r, gamma2):
    """FIPS 204 Algorithm 36 as written, with division: what `p_decompose`
    means."""
    alpha = 2 * gamma2
    r = r % Q
    r0 = r % alpha
    if r0 > alpha // 2:
        r0 -= alpha
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // alpha, r0


def p_exceeds_lane(c, bound):
    """`Poly::exceeds`'s test of one coefficient."""
    ab = c - ((c >> 31) & (2 * c))
    return (bound - ab - 1) >> 31 != 0


def _regs(mem, base):
    return [mem[(base, 32 * r)] for r in range(32)]


def _flag_ref(mem, values, k):
    f = list(mem[("f", 0)])
    for v in values:
        for i in range(NW):
            f[i] |= (k[i] - v[i]) | (v[i] + k[i])
    return [s32(x) for x in f]


def _meaning_flags(mem, got, values, bound):
    """The flag vector says whether any coefficient fails, as `exceeds`
    decides, or the flags were set on entry."""
    want = any(x < 0 for x in mem[("f", 0)]) or any(
        p_exceeds_lane(c, b) for v in values for c, b in zip(v, bound))
    assert want == any(x < 0 for x in got[("f", 0)]), "flag disagrees with exceeds"


def ref_reduce(mem):
    return {("a", 32 * r): [p_reduce32(x) for x in v] for r, v in enumerate(_regs(mem, "a"))}


def ref_w1(gamma2):
    def ref(mem):
        out = {}
        for r, v in enumerate(_regs(mem, "a")):
            w = [p_caddq(p_reduce32(x)) for x in v]
            out[("a", 32 * r)] = w
            out[("o", 32 * r)] = [p_decompose(x, gamma2)[0] for x in w]
        return out

    def meaning(mem, got):
        for r in range(32):
            for x, w, h in zip(mem[("a", 32 * r)], got[("a", 32 * r)], got[("o", 32 * r)]):
                assert 0 <= w < Q and (w - x) % Q == 0
                assert h == fips_decompose(w, gamma2)[0]
    return ref, meaning


def ref_z(mem):
    out = {}
    zs = []
    for r in range(32):
        z = [p_reduce32(y + c) for y, c in zip(mem[("o", 32 * r)], mem[("a", 32 * r)])]
        out[("o", 32 * r)] = z
        zs.append(z)
    out[("f", 0)] = _flag_ref(mem, zs, mem[("k", 0)])
    return out


def meaning_z(mem, got):
    _meaning_flags(mem, got, [got[("o", 32 * r)] for r in range(32)], [k + 1 for k in mem[("k", 0)]])


def ref_r0(gamma2):
    def ref(mem):
        out = {}
        r0s = []
        for r in range(32):
            d = [w - c for w, c in zip(mem[("o", 32 * r)], mem[("a", 32 * r)])]
            out[("o", 32 * r)] = d
            r0s.append([p_decompose(x, gamma2)[1] for x in d])
        out[("f", 0)] = _flag_ref(mem, r0s, mem[("k", 0)])
        return out

    def meaning(mem, got):
        r0s = []
        for r in range(32):
            r0s.append([fips_decompose(x, gamma2)[1] for x in got[("o", 32 * r)]])
        _meaning_flags(mem, got, r0s, [k + 1 for k in mem[("k", 0)]])
    return ref, meaning


def ref_hint(gamma2):
    def ref(mem):
        out = {}
        probes = []
        for r in range(32):
            a, b = mem[("a", 32 * r)], mem[("b", 32 * r)]
            probes.append([p_reduce32(x) for x in a])
            # `make_hint(z, r)` with `z = -a`, `r = b + a`, as `scheme.rs`
            # calls it: high(r) != high(reduce_q(r + z)).
            out[("o", 32 * r)] = [int(p_decompose(y + x, gamma2)[0] != p_decompose(p_reduce_q(y + x - x), gamma2)[0])
                                  for x, y in zip(a, b)]
        out[("f", 0)] = _flag_ref(mem, probes, [gamma2 - 1] * NW)
        return out

    def meaning(mem, got):
        probes = [[p_reduce32(x) for x in mem[("a", 32 * r)]] for r in range(32)]
        _meaning_flags(mem, got, probes, [gamma2] * NW)
        for r in range(32):
            for x, y, h in zip(mem[("a", 32 * r)], mem[("b", 32 * r)], got[("o", 32 * r)]):
                assert h == int(fips_decompose(y + x, gamma2)[0] != fips_decompose(y, gamma2)[0])
    return ref, meaning


Y_BOUND = (-(1 << 19) + 1, 1 << 19)
K_BOUND = (0, 1 << 19)
ROUND_KERNELS = [
    ("reduce", k_reduce, {"in": {"a": "pointwise_acc"}, "inplace": ("a",),
                          "ref": ref_reduce, "meaning": None}, None),
    ("w1_32", make_w1(GAMMA2_32), {"in": {"a": "inv_ntt_top"}, "inplace": ("a",),
                                   "ref": ref_w1(GAMMA2_32)[0], "meaning": ref_w1(GAMMA2_32)[1]}, None),
    ("w1_88", make_w1(GAMMA2_88), {"in": {"a": "inv_ntt_top"}, "inplace": ("a",),
                                   "ref": ref_w1(GAMMA2_88)[0], "meaning": ref_w1(GAMMA2_88)[1]}, None),
    ("z", k_z, {"in": {"o": Y_BOUND, "a": "inv_ntt_top", "f": I32, "k": K_BOUND},
                "inplace": ("o", "f"), "ref": ref_z, "meaning": meaning_z}, None),
    ("r0_32", make_r0(GAMMA2_32), {"in": {"o": "w1_32.a", "a": "inv_ntt_top", "f": I32, "k": K_BOUND},
                                   "inplace": ("o", "f"), "ref": ref_r0(GAMMA2_32)[0],
                                   "meaning": ref_r0(GAMMA2_32)[1]}, None),
    ("r0_88", make_r0(GAMMA2_88), {"in": {"o": "w1_88.a", "a": "inv_ntt_top", "f": I32, "k": K_BOUND},
                                   "inplace": ("o", "f"), "ref": ref_r0(GAMMA2_88)[0],
                                   "meaning": ref_r0(GAMMA2_88)[1]}, None),
    ("hint_32", make_hint(GAMMA2_32), {"in": {"a": "inv_ntt_top", "b": "r0_32.o", "f": I32},
                                       "inplace": ("f",), "ref": ref_hint(GAMMA2_32)[0],
                                       "meaning": ref_hint(GAMMA2_32)[1]}, None),
    ("hint_88", make_hint(GAMMA2_88), {"in": {"a": "inv_ntt_top", "b": "r0_88.o", "f": I32},
                                       "inplace": ("f",), "ref": ref_hint(GAMMA2_88)[0],
                                       "meaning": ref_hint(GAMMA2_88)[1]}, None),
]


# ---------------------------------------------------------------------------
# Build and check
# ---------------------------------------------------------------------------


def resolve_specs(kernels=None):
    """Replace each input bound named after a kernel with the widest bound
    the graph proved for that kernel's outputs (`name`), or for its outputs
    through one pointer (`name.base`)."""
    done = {}
    out = []
    for name, fn, spec, table in kernels or KERNELS + ROUND_KERNELS:
        spec = dict(spec, **{"in": dict(spec["in"])})
        for base, iv in spec["in"].items():
            if isinstance(iv, str):
                spec["in"][base] = done[iv]
        g = G.Graph(f"mldsa_{name}")
        bk = GraphBackend(g, spec, table)
        fn(bk)
        lo = min(iv[0] for (_, _, n) in g.outputs for iv in n.bounds[0])
        hi = max(iv[1] for (_, _, n) in g.outputs for iv in n.bounds[0])
        done[name] = (lo, hi)
        for b in {b for (b, _, _) in g.outputs}:
            done[f"{name}.{b}"] = (min(iv[0] for (bb, _, n) in g.outputs if bb == b for iv in n.bounds[0]),
                                   max(iv[1] for (bb, _, n) in g.outputs if bb == b for iv in n.bounds[0]))
        out.append((name, fn, spec, table))
    check_chain(done)
    return out


def check_chain(done):
    """Each kernel's outputs inside the inputs of the kernel the Rust code
    calls next on them: what the proof maps' preconditions need of their
    callers. `ntt_top` into `ntt_bottom` and `inv_ntt_bottom` into
    `inv_ntt_top` are so by construction (`resolve_specs`); here, the
    forward transform's output inside the products' operands, `l <= 7`
    products inside an accumulator's input, an accumulated sum `reduce`d
    inside the inverse transform's input, and one product inside it."""
    def inside(a, b, what):
        assert b[0] <= a[0] and a[1] <= b[1], f"{what}: {a} not inside {b}"
    prod_in = (-9 * Q + 1, 9 * Q - 1)
    inside(done["ntt_bottom"], prod_in, "ntt out -> pointwise in")
    lo, hi = done["pointwise"]
    inside((7 * lo, 7 * hi), (-8 * Q, 8 * Q), "7 products -> pointwise_acc accumulator")
    inside(done["pointwise"], (-QM, QM), "one product -> inv_ntt_bottom in")
    if "reduce" in done:
        inside(done["reduce"], (-QM, QM), "reduce out -> inv_ntt_bottom in")


class MapAlloc(G.Alloc):
    """`Alloc` that records, per emitted instruction, the node it was
    emitted for."""

    def __init__(self, g, order):
        super().__init__(g, order)
        self.rec = []

    def emit(self, op, dst, srcs, imm=None):
        self.rec.append({"op": op, "dst": dst, "node": self.order[self.pos].id})
        super().emit(op, dst, srcs, imm)


def build(name, fn, spec, table):
    g = G.Graph(f"mldsa_{name}")
    bk = GraphBackend(g, spec, table)
    fn(bk)
    order = G.schedule(g)
    al = MapAlloc(g, order)
    prog = al.run()
    assert len(prog) == len(al.rec)
    check_in_place(name, spec, prog)
    return g, bk, al, prog


def check_in_place(name, spec, prog):
    """An in-place kernel reads its buffer only through `ld`, and never a
    vector after an output has been stored over it. (The vectors are whole
    32-byte slots, so two either coincide or do not overlap.)"""
    for base in spec["inplace"]:
        stored = set()
        for op, dst, srcs, imm in prog:
            if op == "store" and imm[0] == base:
                stored.add(imm[1])
            elif op == "ld" and imm[0] == base:
                assert imm[1] not in stored, f"{name}: {base} + {imm[1]} loaded after a store over it"
            else:
                for s in srcs:
                    assert not (isinstance(s, tuple) and s[0] == "mem" and s[1] == base), (
                        f"{name}: {base} read as a memory operand")


def shadow(g, al, prog):
    """Run the program on node names instead of values: which node each
    register holds after every instruction. Returns, per `vpmuldq`, the nodes
    of its operands, and fails if any instruction's operands are not its
    node's arguments."""
    byid = {x.id: x for x in g.nodes}
    rev_spill = {off: nid for nid, off in al.spill.items()}
    regs = [None] * G.NREGS

    def node_of(s):
        if s[0] == "reg":
            return regs[s[1]]
        if s[0] == "const_v":
            c = [x for x in g.nodes if x.op == "cvec" and x.imm == s[1]]
            assert len(c) == 1
            return c[0].id
        if s[0] == "mem" and s[1] == "t":
            return rev_spill[s[2]]
        if s[0] == "mem":
            return g._mem[(s[1], s[2])].id
        raise AssertionError(s)

    muls = []
    for i, ((op, dst, srcs, imm), r) in enumerate(zip(prog, al.rec)):
        n = byid[r["node"]]
        if op in ("load", "copy"):
            regs[dst] = node_of(srcs[0])
            continue
        if op == "store":
            if imm[0] != "t":
                assert regs[srcs[0]] in [m.id for (b, o, m) in g.outputs if (b, o) == imm], (op, imm)
            continue
        assert op == n.op, (op, n)
        got = [node_of(s) for s in srcs]
        want = [a.id for a in n.args]
        if n.op in G.COMMUTES:
            assert sorted(got) == sorted(want), (i, op, got, want)
        else:
            assert got == want, (i, op, got, want)
        if op in ("muldq", "mulld"):
            ops = []
            for s, nid in zip(srcs, got):
                o = {"node": nid}
                if s[0] == "reg":
                    o["reg"] = s[1]
                elif s[0] == "const_v":
                    o["const"] = list(s[1])
                elif s[1] == "t":
                    o["spill"] = s[2]
                else:
                    o["mem"] = [s[1], s[2]]
                ops.append(o)
            muls.append({"dst": dst, "node": n.id, "op": op, "operands": ops, "prog": i})
        regs[dst] = n.id
    return muls


def lanes_in(rng, iv, mode, wide):
    lo, hi = iv
    if wide:
        lo, hi = I32
    if mode == 1:
        return [hi] * NW
    if mode == 2:
        return [lo] * NW
    if mode == 3:
        return [hi if i % 2 == 0 else lo for i in range(NW)]
    if mode == 4:
        return [0] * NW
    if mode == 5:
        # Inside the bounds: for a bound that is not symmetric about zero,
        # -1 (or 0 and 1) may not be.
        return [rng.choice(tuple(v for v in (lo, hi, 0, 1, -1) if lo <= v <= hi)) for _ in range(NW)]
    return [rng.randint(lo, hi) for _ in range(NW)]


def sim_kernel(prog, mem):
    """Run `prog` on `mem`, `(base, off) -> eight signed lanes`; returns the
    memory after, likewise."""
    m = {k: [x & M64 for x in words_of(v)] for k, v in mem.items()}
    G.Sim(m).run_lanes(prog)
    return {k: dwords_of(v) for k, v in m.items()}


def table_mem(table):
    words = TABLES[table]
    return [{("z", 32 * v): words[b][8 * v:8 * v + 8] for v in range(len(words[b]) // 8)} for b in range(4)]


def check(name, fn, spec, table, g, bk, prog, trials):
    rng = random.Random(sum(map(ord, name)))
    bounds_out = {(b, o): n.bounds[0] for (b, o, n) in g.outputs}
    tmems = table_mem(table) if table is not None else [{}]
    for t in range(trials):
        # The first trials at the extremes; a tenth of all with every lane
        # anywhere in i32, where only the exact comparison applies.
        wide = t % 10 == 9
        mode = t % 6 if t < 60 else 0
        mem = {}
        for base, off, _ in bk.inputs:
            mem[(base, off)] = lanes_in(rng, spec["in"][base], mode, wide)
        tb = t % len(tmems)
        full = {**mem, **tmems[tb]}
        got = sim_kernel(prog, full)
        if "ref" in spec:
            # A rounding kernel: the instructions' semantics on any input,
            # and inside the bounds, the portable code's integers, what
            # they mean, and the bounds the graph proved.
            ex = ExactBackend(mem)
            fn(ex)
            for key, want in ex.out_.items():
                assert got[key] == want, f"{name}: trial {t} {key} differs from its formula"
            if not wide:
                for key, want in spec["ref"](mem).items():
                    assert got[key] == want, (
                        f"{name}: trial {t} {key} differs from the portable integers:"
                        f" {got[key]} {want}")
                    for x, iv in zip(got[key], bounds_out[key]):
                        assert iv[0] <= x <= iv[1], f"{name}: trial {t} {key} {x} outside {iv}"
                if spec["meaning"] is not None:
                    spec["meaning"](mem, got)
            continue
        ex = ExactBackend(mem, TABLES[table][tb] if table is not None else None)
        fn(ex)
        md = ModBackend(mem, ex.table)
        fn(md)
        for key, want in ex.out_.items():
            assert got[key] == want, f"{name}: trial {t} {key} differs from the portable integers\n{got[key]}\n{want}"
            if not wide:
                assert [x % Q for x in got[key]] == md.out_[key], f"{name}: trial {t} {key} differs modulo q"
                for x, iv in zip(got[key], bounds_out[key]):
                    assert iv[0] <= x <= iv[1], f"{name}: trial {t} {key} {x} outside {iv}"


# ---------------------------------------------------------------------------
# The whole transforms, against an independent transcription of `poly`
# ---------------------------------------------------------------------------


def ref_ntt(c):
    c = list(c)
    k, ln = 0, 128
    while ln > 0:
        start = 0
        while start < N:
            k += 1
            zeta = ZETAS[k]
            for j in range(start, start + ln):
                t = montgomery_reduce(zeta * c[j + ln])
                c[j + ln] = s32(c[j] - t)
                c[j] = s32(c[j] + t)
            start += 2 * ln
        ln >>= 1
    return c


def ref_inv_ntt(c):
    c = list(c)
    k, ln = N, 1
    while ln < N:
        start = 0
        while start < N:
            k -= 1
            zeta = -ZETAS[k]
            for j in range(start, start + ln):
                t = c[j]
                c[j] = s32(t + c[j + ln])
                c[j + ln] = s32(t - c[j + ln])
                c[j + ln] = montgomery_reduce(zeta * c[j + ln])
            start += 2 * ln
        ln <<= 1
    return [montgomery_reduce(INV_SCALE * x) for x in c]


def call(progs, name, polys, base_of, at, table=None):
    """One kernel call as `avx2.rs` makes it: each base `base_of[b]` names a
    polynomial in `polys`, read and written at coefficient `at`."""
    prog, ins, outs = progs[name]
    mem = {}
    for base, off in ins:
        i = at + off // 4
        mem[(base, off)] = polys[base_of[base]][i:i + 8]
    if table is not None:
        mem.update(table)
    got = sim_kernel(prog, mem)
    for base, off in outs:
        i = at + off // 4
        polys[base_of[base]][i:i + 8] = got[(base, off)]


def drive_ntt(progs, c):
    p = {"c": list(c)}
    for i in range(4):
        call(progs, "ntt_top", p, {"a": "c"}, 8 * i)
    for b, tm in enumerate(table_mem(False)):
        call(progs, "ntt_bottom", p, {"a": "c"}, 64 * b, tm)
    return p["c"]


def drive_inv_ntt(progs, c):
    p = {"c": list(c)}
    for b, tm in enumerate(table_mem(True)):
        call(progs, "inv_ntt_bottom", p, {"a": "c"}, 64 * b, tm)
    for i in range(4):
        call(progs, "inv_ntt_top", p, {"a": "c"}, 8 * i)
    return p["c"]


def drive_pointwise(progs, name, a, b, acc):
    p = {"a": list(a), "b": list(b), "o": list(acc)}
    call(progs, name, p, {"a": "a", "b": "b", "o": "o"}, 0)
    return p["o"]


def check_whole(progs, trials):
    rng = random.Random(204)
    ext = [Q - 1, -(Q - 1)]
    for t in range(trials):
        if t == 0:
            c = [Q - 1] * N
        elif t == 1:
            c = [-(Q - 1)] * N
        elif t == 2:
            c = [ext[i % 2] for i in range(N)]
        elif t == 3:
            c = [rng.randint(*I32) for _ in range(N)]  # past every bound: wrapping
        else:
            c = [rng.randint(-(Q - 1), Q - 1) for _ in range(N)]
        assert drive_ntt(progs, c) == ref_ntt(c), f"ntt: whole-transform trial {t} differs"
        assert drive_inv_ntt(progs, c) == ref_inv_ntt(c), f"inv_ntt: whole-transform trial {t} differs"
        a = [rng.randint(-9 * Q + 1, 9 * Q - 1) for _ in range(N)]
        b = [rng.randint(-9 * Q + 1, 9 * Q - 1) for _ in range(N)]
        if t == 3:
            a = [rng.randint(*I32) for _ in range(N)]
            b = [rng.randint(*I32) for _ in range(N)]
        want = [montgomery_reduce(x * y) for x, y in zip(a, b)]
        assert drive_pointwise(progs, "pointwise", a, b, [0] * N) == want, f"pointwise: trial {t}"
        acc = [rng.randint(-8 * Q, 8 * Q) for _ in range(N)]
        want = [s32(x + y) for x, y in zip(acc, want)]
        assert drive_pointwise(progs, "pointwise_acc", a, b, acc) == want, f"pointwise_acc: trial {t}"


# ---------------------------------------------------------------------------
# Proof maps
# ---------------------------------------------------------------------------

_HERE = os.path.dirname(os.path.abspath(__file__))
MAP_DIR = os.path.join(_HERE, "mldsa_avx2_proof_map")
RUST_PATH = os.path.join(_HERE, "..", "crates", "ic-mldsa", "src", "avx2_kernels.rs")
ROUND_RUST_PATH = os.path.join(_HERE, "..", "crates", "ic-mldsa", "src", "avx2_round.rs")
ROUND_MAP_ABOUT = ("Proof map of the ML-DSA AVX2 rounding kernel `%s`: the scheduled graph, what each node "
                   "means, the instruction and register defining each node, every vpmulld with the nodes "
                   "it multiplies, the coefficient each input and output lane holds with the bounds assumed "
                   "and proved, and the constant table. Generated by scripts/gen_mldsa_avx2.py for "
                   "IronProof's functional targets; edit that, not this.")
MAP_ABOUT = ("Proof map of the ML-DSA AVX2 kernel `%s`: the scheduled graph, what each node means, "
             "the instruction and register defining each node, every vpmuldq with the nodes it "
             "multiplies, the coefficient each input and output lane holds with the bounds assumed "
             "and proved, and the constant and zeta tables. Generated by scripts/gen_mldsa_avx2.py "
             "for IronProof's functional targets; edit that, not this.")


def coefficient(name, base, off, lane):
    """The coefficient, counted from the kernel's pointer for `base`, that
    lane `lane` of the vector at byte `off` holds."""
    return off // 4 + lane


def proof_map(name, spec, table, g, bk, al, prog, consts):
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
        d = {"id": n.id, "op": n.op, "args": [a.id for a in n.args]}
        if n.imm is not None:
            d["imm"] = list(n.imm) if isinstance(n.imm, tuple) else n.imm
        if n.base is not None:
            d["base"], d["off"] = n.base, n.off
        if n.id in defs:
            d["def"] = defs[n.id]
        if n.id in bk.tags:
            d["tags"] = bk.tags[n.id]
        nodes.append(d)

    def vec(base, off, n):
        return {"base": base, "off": off, "node": n.id,
                "coefficients": [coefficient(name, base, off, l) for l in range(NW)],
                "bounds": [list(iv) for iv in n.bounds[0]]}

    m = {
        "about": (ROUND_MAP_ABOUT if "ref" in spec else MAP_ABOUT) % name,
        "kernel": name,
        "nodes": nodes,
        "inputs": [vec(b, o, n) for (b, o, n) in bk.inputs],
        "outputs": [vec(b, o, n) for (b, o, n) in g.outputs],
        "muls": muls,
        "constants": {"q": Q, "qinv": QINV, "words32": consts},
    }
    if table is not None:
        lay, _ = table_layout()
        m["zeta_tables"] = {
            "layout": [{"entry": f"{kind}{k}", "off": lay[(kind, k)][0], "vectors": lay[(kind, k)][1]}
                       for kind, k in ENTRIES],
            "blocks": TABLES[table],
        }
    return m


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

FEATURES = "AVX2"


def kernel_consts(results, kernels=None):
    """One table of 32-byte constants for every kernel of a group, in kernel
    order: the transforms' (`KERNELS`) and the rounding kernels'
    (`ROUND_KERNELS`) are separate tables, so that adding to one leaves the
    other's text and proof maps as they were."""
    consts = G.Consts()
    for name, *_ in kernels or KERNELS:
        G.register_consts(results[name][3], consts)
    words = consts.layout()
    return consts, words


ROUND_HEADER = """//! ML-DSA's rounding and bound checks on AVX2, each kernel one `asm!`
//! block: `reduce32` before an inverse transform, `w1`, the checks on `z`
//! and on `w - c s2`, and `MakeHint`.
//!
//! GENERATED by `scripts/gen_mldsa_avx2.py`; edit that, not this. The
//! script's notes ("The rounding kernels") say what each computes, why the
//! integers are the portable code's, and how the emitted instructions are
//! checked before they are written; `scripts/mldsa_avx2_proof_map/` holds
//! the proof maps.
//!
//! A register is eight coefficients, `i32`, in order. Every kernel reads
//! and writes through the pointers it is given and reads constants from
//! its table; nothing branches, every address is one of those registers
//! plus a constant, and every instruction is an integer-domain AVX2 one.
//! `crate::avx2` makes the calls."""


def write_rust(path, results, kernels=None):
    rounding = kernels is not None
    kernels = kernels or KERNELS
    consts, words = kernel_consts(results, kernels)
    _, tw = table_layout()
    out = []
    w = out.append
    if rounding:
        for line in ROUND_HEADER.splitlines():
            w(line)
    else:
        w("//! ML-DSA's number-theoretic transform, its inverse and the pointwise")
        w("//! products on AVX2, each kernel one `asm!` block.")
        w("//!")
        w("//! GENERATED by `scripts/gen_mldsa_avx2.py`; edit that, not this. The")
        w("//! script's notes say why these are assembly, how the formulas are lowered")
        w("//! and bounded, and how the emitted instructions are checked before they")
        w("//! are written; `scripts/mldsa_avx2_proof_map/` holds the proof maps.")
        w("//!")
        w("//! A register is eight coefficients, `i32`, in order. Every kernel reads")
        w("//! and writes through the pointers it is given and reads constants from")
        w("//! its tables; nothing branches, every address is one of those registers")
        w("//! plus a constant, and every instruction is an integer-domain AVX2 one.")
        w("//! `crate::avx2` makes the calls.")
    w("")
    w("#![allow(clippy::missing_safety_doc)]")
    w("")
    w("use core::arch::asm;")
    w("")
    w("/// The constants, 32-byte aligned for the vector operands.")
    w("#[repr(C, align(32))]")
    w("struct ConstTable<const K: usize>([u64; K]);")
    w("")
    spill = max(results[name][4] for name, *_ in kernels)
    assert spill == 0, "a kernel spills; the Rust side provides no spill space"
    w("#[rustfmt::skip]")
    w(f"static CONSTS: ConstTable<{len(words)}> = ConstTable([")
    for i in range(0, len(words), 4):
        w("    " + ", ".join(f"0x{x:016x}" for x in words[i:i + 4]) + ",")
    w("]);")
    w("")
    if not rounding:
        write_zeta_tables(w, tw)
    for name, fn, spec, table in kernels:
        write_kernel(w, results, name, fn, spec, consts)
    open(path, "w", newline="\n").write("\n".join(out))
    import subprocess
    subprocess.run(["rustfmt", "--edition", "2021", path], check=True)


def write_zeta_tables(w, tw):
    w("/// One block's zeta table, for `ntt_bottom` or `inv_ntt_bottom`: what")
    w("/// `scripts/gen_mldsa_avx2.py` documents as `ENTRIES`, checked in")
    w("/// `crate::avx2_oracle`'s tests against the tables the intrinsics")
    w("/// derive from `crate::poly::ZETAS`.")
    w("#[repr(C, align(32))]")
    w(f"pub(crate) struct ZetaTable(pub(crate) [i32; {tw}]);")
    w("")
    for inv, nm in ((False, "NTT_ZETAS"), (True, "INV_NTT_ZETAS")):
        w(f"/// The four blocks' tables for `{'inv_ntt_bottom' if inv else 'ntt_bottom'}`.")
        w("#[rustfmt::skip]")
        w(f"pub(crate) static {nm}: [ZetaTable; 4] = [")
        for b in range(4):
            w("    ZetaTable([")
            t = TABLES[inv][b]
            for i in range(0, len(t), 8):
                w("        " + ", ".join(str(x) for x in t[i:i + 8]) + ",")
            w("    ]),")
        w("];")
        w("")


def write_kernel(w, results, name, fn, spec, consts):
    if True:
        g, bk, al, prog, nspill = results[name]
        text = G.to_text(prog, consts)
        used = set()
        for line in text:
            for r in ("a", "b", "o", "z", "t", "c", "f", "k"):
                if "{" + r + "}" in line:
                    used.add(r)
        for line in (fn.__doc__ or "").strip().splitlines():
            w(f"/// {line.strip()}" if line.strip() else "///")
        n_mul = sum(1 for q in prog if q[0] == "muldq")
        n_mulld = sum(1 for q in prog if q[0] == "mulld")
        w("///")
        if n_mulld:
            w(f"/// {len(prog)} instructions, {n_mulld} of them `vpmulld`; nothing spilled.")
        else:
            w(f"/// {len(prog)} instructions, {n_mul} of them `vpmuldq`; nothing spilled.")
        w("///")
        w("/// # Safety")
        w("///")
        ext = G.access_extents(text)
        written = {imm[0] for op, _, _, imm in prog if op == "store"}
        parts = []
        for base in ("o", "a", "b", "z", "f", "k"):
            if base in ext:
                verb = "readable and writable" if base in written and base in spec["in"] else (
                    "writable" if base in written else "readable")
                parts.append(f"`{base}` must be {verb} for {ext[base] // 4} `i32`s")
        safety = f"The CPU must have {FEATURES}. " + "; ".join(parts) + "."
        if "o" in ext and "f" not in ext:
            safety += " `o` must not overlap `a` or `b`."
        if "f" in ext:
            # The rounding kernels: no written vector may overlap another.
            others = " or ".join(f"`{x}`" for x in ("a", "b", "k") if x in ext)
            if "o" in ext:
                safety += f" `o` must not overlap {others} or `f`;"
                safety += f" `f` must not overlap {others}."
            else:
                safety += f" `f` must not overlap {others}."
        for line in textwrap.wrap(safety, 76):
            w(f"/// {line}")
        w("#[inline(never)]")
        params = []
        for r in ("o", "a", "b", "z", "f", "k"):
            if r in used:
                ty = "*mut i32" if r in written else "*const i32"
                params.append(f"{r}: {ty}")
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
        for r in ("o", "a", "b", "z", "f", "k"):
            if r in used:
                w(f"            {r} = in(reg) {r},")
        if "c" in used:
            w("            c = in(reg) CONSTS.0.as_ptr(),")
        regs = ", ".join(f'out("xmm{i}") _' for i in range(16))
        w(f"            {regs},")
        w("            options(nostack, preserves_flags),")
        w("        );")
        w("    }")
        w("}")
        w("")


def proof_maps(results, kernels=None):
    rounding = kernels is not None
    kernels = kernels or KERNELS
    consts, words = kernel_consts(results, kernels)
    words32 = [x for wd in words for x in ((wd & M32), wd >> 32)]
    words32 = [s32(x) for x in words32]
    out = {}
    for name, fn, spec, table in kernels:
        g, bk, al, prog, _ = results[name]
        m = proof_map(name, spec, table, g, bk, al, prog, words32)
        # The text with the shared table's offsets, as the Rust file has it.
        m["text"] = G.to_text(prog, consts)
        out[f"{name}.json"] = map_text(m)
    return out


def compare_committed(results):
    import tempfile
    bad = []
    with tempfile.TemporaryDirectory() as d:
        for path, kernels in ((RUST_PATH, None), (ROUND_RUST_PATH, ROUND_KERNELS)):
            tmp = os.path.join(d, os.path.basename(path))
            write_rust(tmp, results, kernels)
            if not os.path.exists(path) or open(tmp, newline="").read() != open(path, newline="").read():
                bad.append(os.path.normpath(path))
    for fname, text in {**proof_maps(results), **proof_maps(results, ROUND_KERNELS)}.items():
        path = os.path.join(MAP_DIR, fname)
        if not os.path.exists(path) or open(path, newline="").read() != text:
            bad.append(path)
    if bad:
        print("out of date, rerun scripts/gen_mldsa_avx2.py:\n  " + "\n  ".join(bad), file=sys.stderr)
        sys.exit(1)
    print("committed Rust file and proof maps match", file=sys.stderr)


def main():
    check_only = "--check" in sys.argv
    trials = 300
    for a in sys.argv[1:]:
        if a.startswith("--trials="):
            trials = int(a.split("=")[1])
    # In the order the formula builds them: by critical path the allocator
    # spills in every kernel (5 to 19 values), in this order in none.
    G.SCHED = "id"
    results = {}
    progs = {}
    for name, fn, spec, table in resolve_specs():
        g, bk, al, prog = build(name, fn, spec, table)
        check(name, fn, spec, table, g, bk, prog, trials)
        n_mul = sum(1 for q in prog if q[0] == "muldq")
        ob = (min(iv[0] for (_, _, n) in g.outputs for iv in n.bounds[0]),
              max(iv[1] for (_, _, n) in g.outputs for iv in n.bounds[0]))
        print(f"mldsa {name}: {len(prog)} instructions, {n_mul} vpmuldq, {al.nspill} spills, "
              f"inputs {spec['in']}, outputs within {ob}, "
              f"critical path {G.estimate(prog, False)}, with pipes {G.estimate(prog)} cycles", file=sys.stderr)
        results[name] = (g, bk, al, prog, al.nspill)
        ins = [(b, o) for (b, o, _) in bk.inputs]
        outs = [(b, o) for (b, o, _) in g.outputs]
        progs[name] = (prog, ins, outs)
    check_whole(progs, max(8, trials // 20))
    print("all kernels agree with the portable integers and the arithmetic modulo q", file=sys.stderr)
    if check_only:
        compare_committed(results)
        return
    write_rust(sys.argv[1], results)
    write_rust(os.path.join(os.path.dirname(os.path.abspath(sys.argv[1])), "avx2_round.rs"), results,
               ROUND_KERNELS)
    os.makedirs(MAP_DIR, exist_ok=True)
    for fname, text in {**proof_maps(results), **proof_maps(results, ROUND_KERNELS)}.items():
        open(os.path.join(MAP_DIR, fname), "w", newline="\n").write(text)


if __name__ == "__main__":
    main()
