"""Check the exact equations used at the IronProof / Lean boundary."""
import ast
import re

from recording import require


def signed(x):
    return f"({x} - (({x} >> 63) << 64))"


def fields(x):
    s = signed(x)
    high = f"(({s} + 2^20) >> 21)"
    return (f"(bits({s} + 2^20, 21) - 2^20)", f"(bits({high} + 2^20, 21) - 2^20)",
            f"(({high} + 2^20) >> 21)")


def batches(stages):
    """Match Equations, entry and both truncated nextLow results in order."""
    require(stages["entry"][:3] == ["F0p == bits(f0, 20) + 2^64 - 2^41",
                                    "G0p == bits(g0, 20) + 2^64 - 2^62", "Z0p == zeta"],
            "initial packing")
    for batch, glue in enumerate(("glue1", "glue2", "matrix1")):
        f, g, z = [f"{v}{batch}p" for v in "FGZ"]
        for n in range(1, 21):
            a, b, c = [f"b{batch}{v}{n}" for v in "fgz"]
            o = f"bits({g}, 1)"
            w = f"(({z} >> 63)*{o})"
            equations = []
            for x, y, u, v in zip(fields(f), fields(g), fields(a), fields(b)):
                equations.extend([f"{u} == {x} + {w}*({y} - {x})",
                                  f"2*{v} == {y} + {o}*{x} - 2*{w}*{x}"])
            equations.append(f"{signed(c)} == {w}*(-2 - {signed(z)}) + (1 - {w})*({signed(z)} - 1)")
            require(stages[f"b{batch}step{n}"][:7] == equations, f"masked step {batch}/{n}")
            f, g, z = a, b, c
        for col, value in zip("UVQR", fields(f)[1:] + fields(g)[1:]):
            name = "NR1" if col == "R" and not batch else f"{col}{batch+1}"
            sign = "" if name == "NR1" else "-"
            require(f"{signed(name)} == {sign}{value}" in stages[glue], "matrix unpack")
        out = ("Z1p", "Z2p", "ZO")[batch]
        require(f"{out} == {z}" in stages[glue], "zeta transfer")
    require({
        "bits(FL1, 40) == bits((bits(U1*f0 + V1*g0, 64) >> 20), 40)",
        "bits(GL1, 40) == bits((bits(Q1*f0 - NR1*g0, 64) >> 20), 40)",
        "F1p == bits(FL1, 20) + 2^64 - 2^41", "G1p == bits(GL1, 20) + 2^64 - 2^62"
    }.issubset(stages["glue1"]), "first low words")
    require({
        "F2p == bits((bits(U2*FL1 + V2*GL1, 64) >> 20), 20) + 2^64 - 2^41",
        "G2p == bits((bits(Q2*FL1 + R2*GL1, 64) >> 20), 20) + 2^64 - 2^62",
        f"{signed('NV2')} == -{signed('V2')}", f"{signed('NR2')} == -{signed('R2')}"
    }.issubset(stages["glue2"]), "second low words")


def matrix(posts):
    """Emit the signed matrix composition for Lean to check by ring identities."""
    names = {f"{col}{i}": f"m{i}.{col.lower()}" for i in range(1, 4) for col in "UVQR"}
    names.update(NV2="(-m2.v)", NR2="(-m2.r)", NR1="(-m1.r)", NR1r="(-m1.r)")

    def term(node):
        if isinstance(node, ast.Name):
            return names[node.id]
        if isinstance(node, ast.Constant) and node.value == 4:
            return "4"
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mult)):
            op = "+" if isinstance(node.op, ast.Add) else "*"
            return f"({term(node.left)} {op} {term(node.right)})"
        raise ValueError("unexpected matrix expression")

    lines = ["def assembled (m1 m2 m3 : Matrix) : Matrix :="]
    for i, name in zip((0, 1, 2, 3, 13, 14, 15, 16), ("U21", "V21", "Q21", "QV", "UU", "VV", "QQ", "RR4")):
        lhs, rhs = posts[i].split(" == ")
        require(lhs == signed(name), "matrix order")
        for variable in names:
            rhs = rhs.replace(signed(variable), variable)
        expression = term(ast.parse(rhs, mode="eval").body)
        names[name] = name.lower()
        lines.append(f"  let {names[name]} := {expression}")
    return "\n".join(lines + ["  ⟨uu, vv, qq, rr4⟩"])


def value(row, high):
    first = signed("f0") if row == "f" else row+"0"
    return f"({first} + 2^62*{row}1 + 2^124*{row}2 + 2^186*{row}3 + 2^248*{high})"


def check(target, source):
    stages = {s["name"]: s["postconditions"] for s in target["stages"]}
    batches(stages)
    posts = target["composition"]["postconditions"]
    require(matrix(posts) in source, "Lean matrix translation")
    require("NR1r == NR1" in stages["matrix1"] and "U4m == UU" in stages["matrix2"],
            "matrix copies")
    require({"UU == U4a", "V4s == VV", "Q4s == QQ", "R4s == RR4",
             "Zst == ZO", "zeta_out == ZO"}.issubset(posts), "register aliases")

    # The top-limb equality must identify the very same carry expression.
    # The multiple of P subtracted by update_de is arbitrary in Adjusted.
    for row, u, v, eq, carry in (("f", "U4a", "VV", 229, 236), ("g", "QQ", "RR4", 256, 263),
                                 ("d", "U4m", "V4s", 407, 412), ("e", "Q4s", "R4s", 436, 441)):
        out = row.upper()+"n"
        top, expr = posts[carry].split(" == ")
        lhs, rhs = posts[eq].split(" == ")
        require(top == signed(out+"4") and lhs == "2^62*"+value(out, expr), "row carry")
        pair = "fg" if row in "fg" else "de"
        inputs = [value(r, signed(r+"4")) for r in pair]
        if pair == "de":
            inputs = [f"({val} + (2^255 - 19)*({r}4 >> 63))" for val, r in zip(inputs, pair)]
            rhs, correction = rhs.split(" - (2^255 - 19)*", 1)
            require(correction.startswith("bits(") and correction.endswith(", 62)"), "correction")
        require(rhs == f"{signed(u)}*{inputs[0]} + {signed(v)}*{inputs[1]}", f"row {row}")
        for i in range(5):
            require(f"{row}o{i} == {out}{i}" in stages["de_limb4"], "final store")

def caller(target):
    """Entry.recorded uses the 62-bit limbs, signed top and sign of f[4]."""
    lemma, = target["lemmas"]
    require(lemma == {"target": "ironcrypto.ic-ec.fe64.inv.round", "call": "*3inv5round",
                      "calls": 10, "as": "r"}, "caller contract")
    out = "(o0 + 2^64*o1 + 2^128*o2 + 2^192*o3)"
    last = ("(bits(r9_do0, 62) + 2^62*bits(r9_do1, 62) + 2^124*bits(r9_do2, 62) + "
            "2^186*bits(r9_do3, 62) + 2^248*(bits(r9_do4 + 256, 9) - 256))")
    goals = [f"{out} < P", f"cong({out}, (1 - 2*(r9_fo4 >> 63))*{last}, P)"]
    require(target["constants"]["P"] == "2^255 - 19" and not target["preconditions"]
            and target["postconditions"] == target["composition"]["postconditions"] == goals,
            "caller output contract")
