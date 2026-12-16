"""Translate sha1collisiondetection's tables into Rust for ic_hash::sha1dc.

Usage: gen-sha1dc.py <sha1collisiondetection/lib> <out.rs> [terms.c]

Reads lib/ubc_check.c from Marc Stevens and Dan Shumow's reference
(https://github.com/cr-marcstevens/sha1collisiondetection, MIT) and writes:

- DVS: the 32 disturbance vectors, each with its type, K, B, the step its
  recompression starts from, its bit in the mask, and its 80-word message
  XOR difference, copied as numbers;
- ubc_check: the unavoidable-bit-condition filter. Each C line
  `mask &= (EXPR | ~(BITS));` becomes one Rust line over Wrapping<u32>,
  token for token: W[n] -> w[n], a literal operand N -> Wrapping(N), a
  shift amount stays a number, ~ -> !. Eighteen blocks have the form
  `if (COND) mask &= ~DV;`, where COND is a disjunction of `!(E)` and
  `!(!(E))`; each becomes a Rust `if` over the same expressions. The C file
  guards lines and blocks with `if (mask & BITS)` and the second part with
  `if (mask)`: a guard only skips work that could clear no bit still set,
  so the translation applies everything.

With terms.c, also writes the 93 C expressions, verbatim, as a C function
for the vector program (scripts/sha1dc-ubc-vectors.c), so that each
condition's translation is checked on its own and not only through the
whole filter, where a wrong line can hide behind another that clears the
same bits.

Refuses any line or block not of those forms, and any text in the function
that is none of them, so that a change upstream cannot pass through
silently. (A first version read only the one-line conditions and missed the
blocks; the whole-filter comparison with the reference caught it.)
"""
import re
import sys


def rust(expr):
    """One C expression over uint32_t W[80], token for token over Wrapping<u32>."""
    assert re.fullmatch(r"[W\[\]0-9()^&|<>~ +\-]+", expr), expr
    e = re.sub(r"W\[(\d+)\]", r"w[\1]", expr)
    # A number after a shift operator is a shift amount; any other is an operand.
    e = re.sub(r"(?<![<>\[\d])(\d+)(?![\]\d])", r"Wrapping(\1u32)", e)
    return e.replace("~", "!")


def block_rust(parts):
    """A block's condition: `!(E)` is E == 0, `!(!(E))` is E != 0."""
    return " || ".join(f"({rust(e)}).0 {'!=' if neg else '=='} 0" for e, neg in parts)


def main():
    lib, out = sys.argv[1], sys.argv[2]
    src = open(f"{lib}/ubc_check.c", encoding="utf-8").read()
    bits = dict((n, int(b)) for n, b in re.findall(r"static const uint32_t (DV_\w+_bit)\s*= \(uint32_t\)\(1\) << (\d+);", src))
    assert len(bits) == 32 and sorted(bits.values()) == list(range(32)), bits
    table = src[src.index("dv_info_t sha1_dvs[] ="):src.index("};", src.index("dv_info_t sha1_dvs[] ="))]
    rows = re.findall(r"\{(\d+),(\d+),(\d+),(\d+),(\d+),(\d+), \{([^}]*)\} \}", table)
    dvs = []
    for r in rows:
        kind, k, b, testt, maski, maskb = map(int, r[:6])
        dm = [int(x, 16) for x in r[6].split(",")]
        assert len(dm) == 80
        if kind == 0:
            assert not any(dm) and r is rows[-1]
            continue
        assert kind in (1, 2) and testt in (58, 65) and maski == 0
        name = f"DV_{'I' * kind}_{k}_{b}_bit"
        assert bits[name] == maskb, (name, maskb)
        dvs.append((kind, k, b, testt, maskb, dm))
    assert len(dvs) == 32
    body = src[src.index("void ubc_check("):]
    body = body[:body.index("\n}\n") + 3]
    lines = [l.strip() for l in body.splitlines() if l.strip().startswith("mask &=")]
    assert len(lines) == 93, len(lines)
    block_re = re.compile(r"if \(mask & (DV_\w+)\)\s*if \((.*?)\)\s*mask &= ~(DV_\w+);", re.S)
    blocks = []
    for guard, cond, dv in block_re.findall(body):
        assert guard == dv and dv in bits, (guard, dv)
        parts = []
        for d in cond.split("||"):
            d = " ".join(d.split())
            m = re.fullmatch(r"!\(!\((.*)\)\)", d)
            if m:
                parts.append((m.group(1), True))
                continue
            m = re.fullmatch(r"!\((.*)\)", d)
            assert m, d
            parts.append((m.group(1), False))
        blocks.append((dv, parts))
    assert len(blocks) == 18, len(blocks)
    # Everything in the body is one of: a simple line, a block, a guard
    # `if (mask & BITS)`, `if (mask) {`, braces, the setup and the result.
    rest = block_re.sub("", body)
    rest = re.sub(r"mask &= \(.*\);", "", rest)
    rest = re.sub(r"if \(mask & \(?[A-Za-z0-9_|]+\)?\)", "", rest)
    rest = rest.replace("void ubc_check(const uint32_t W[80], uint32_t dvmask[1])", "")
    rest = rest.replace("uint32_t mask = ~((uint32_t)(0));", "").replace("if (mask) {", "")
    rest = rest.replace("dvmask[0]=mask;", "")
    assert re.fullmatch(r"[\s{}]*", rest), rest
    rust_lines = []
    exprs = []
    for l in lines:
        m = re.fullmatch(r"mask &= \((.*) \| ~\(?([A-Za-z0-9_|]+)\)?\);", l)
        assert m, l
        expr, mask = m.groups()
        assert re.fullmatch(r"[W\[\]0-9()^&|<>~ +\-]+", expr), expr
        e = rust(expr)
        names = mask.split("|")
        assert all(n in bits for n in names), mask
        m_rs = "0x%08x_u32" % sum(1 << bits[n] for n in names)
        why = " ".join(n[3:-4] for n in names)
        rust_lines.append(f"    mask &= {e} | !Wrapping({m_rs}); // {why}")
        exprs.append((expr, e, m_rs))
    w = []
    w.append("// Generated by scripts/gen-sha1dc.py from sha1collisiondetection's")
    w.append("// lib/ubc_check.c. Do not edit; regenerate. The tables are Marc Stevens's")
    w.append("// and Dan Shumow's, under the MIT License:")
    w.append("//")
    lic = open(f"{lib}/../LICENSE.txt", encoding="utf-8").read().strip().splitlines()
    w += [("// " + x).rstrip() for x in lic]
    w.append("")
    w.append("use core::num::Wrapping;")
    w.append("")
    w.append("/// A disturbance vector: type I or II, K and B as in the paper, the step")
    w.append("/// its recompression starts from, its bit in [`ubc_check`]'s mask, and the")
    w.append("/// expanded message's XOR difference.")
    w.append("pub(super) struct Dv {")
    w.append("    // The vector's name, I(K,B) or II(K,B): read by the tests.")
    w.append("    #[cfg_attr(not(test), allow(dead_code))]")
    w.append("    pub(super) kind: u8,")
    w.append("    #[cfg_attr(not(test), allow(dead_code))]")
    w.append("    pub(super) k: u8,")
    w.append("    #[cfg_attr(not(test), allow(dead_code))]")
    w.append("    pub(super) b: u8,")
    w.append("    pub(super) step: usize,")
    w.append("    pub(super) bit: u32,")
    w.append("    pub(super) dm: [u32; 80],")
    w.append("}")
    w.append("")
    w.append("#[rustfmt::skip]")
    w.append(f"pub(super) const DVS: [Dv; {len(dvs)}] = [")
    for kind, k, b, testt, maskb, dm in dvs:
        w.append(f"    Dv {{ kind: {kind}, k: {k}, b: {b}, step: {testt}, bit: {maskb}, dm: [")
        for i in range(0, 80, 8):
            w.append("        " + " ".join(f"0x{x:08x}," for x in dm[i:i + 8]))
        w.append("    ] },")
    w.append("];")
    w.append("")
    w.append("/// The disturbance vectors whose unavoidable bit conditions the expanded")
    w.append("/// message `w` meets, one bit each as [`Dv::bit`]. A vector whose bit is")
    w.append("/// clear cannot have produced this block of a collision.")
    w.append("#[rustfmt::skip]")
    w.append("#[allow(clippy::precedence, clippy::identity_op, clippy::double_parens)]")
    w.append("pub(super) fn ubc_check(w: &[Wrapping<u32>; 80]) -> u32 {")
    w.append("    let mut mask = Wrapping(u32::MAX);")
    w += rust_lines
    for dv, parts in blocks:
        w.append(f"    if {block_rust(parts)} {{")
        w.append(f"        mask &= !Wrapping(0x{1 << bits[dv]:08x}_u32); // {dv[3:-4]}")
        w.append("    }")
    w.append("    mask.0")
    w.append("}")
    w.append("")
    w.append("/// Each condition of [`ubc_check`] on its own, as `EXPR | !BITS`, for the")
    w.append("/// tests to compare with the reference's.")
    w.append("#[cfg(test)]")
    w.append("#[rustfmt::skip]")
    w.append("#[allow(clippy::precedence, clippy::identity_op, clippy::double_parens)]")
    w.append(f"pub(super) fn ubc_terms(w: &[Wrapping<u32>; 80]) -> [u32; {len(exprs) + len(blocks)}] {{")
    w.append("    [")
    for _, e, m_rs in exprs:
        w.append(f"        ({e} | !Wrapping({m_rs})).0,")
    for dv, parts in blocks:
        w.append(f"        if {block_rust(parts)} {{ !(1u32 << {bits[dv]}) }} else {{ u32::MAX }},")
    w.append("    ]")
    w.append("}")
    if len(sys.argv) > 3:
        c = ["/* Generated by scripts/gen-sha1dc.py: ubc_check.c's conditions, verbatim. */",
             "#include <stdint.h>", "#include \"ubc_check.h\"", ""]
        names = re.findall(r"static const uint32_t (DV_\w+_bit)", src)
        for n in names:
            c.append(f"#define {n}_T ((uint32_t)1 << {bits[n]})")
        c.append(f"void ubc_terms(const uint32_t W[80], uint32_t out[{len(exprs) + len(blocks)}]) {{")
        for i, (expr, _, _) in enumerate(exprs):
            line = lines[i]
            mask = re.fullmatch(r"mask &= \((.*) \| ~\(?([A-Za-z0-9_|]+)\)?\);", line).group(2)
            cm = "|".join(n + "_T" for n in mask.split("|"))
            c.append(f"\tout[{i}] = (uint32_t)({expr}) | ~(uint32_t)({cm});")
        for j, (dv, parts) in enumerate(blocks):
            cond = " || ".join(f"!(!({e}))" if neg else f"!({e})" for e, neg in parts)
            c.append(f"\tout[{len(exprs) + j}] = ({cond}) ? ~{dv}_T : 0xffffffffu;")
        c.append("}")
        open(sys.argv[3], "w", encoding="utf-8", newline="\n").write("\n".join(c) + "\n")
    open(out, "w", encoding="utf-8", newline="\n").write("\n".join(w) + "\n")


if __name__ == "__main__":
    main()
