"""Parse IronProof integer specs and verify Lean composition specifications.

Mirrors ironproof_core::spec, ironproof_x86::stage, and
ironproof_cert::cert::intlean for the pinned fe64 targets so the Lean
theorems are mechanically tied to the exact target JSON statements.
"""
import hashlib
import json
from pathlib import Path
import re

from recording import PREFIX, require

ROUND_DIGEST = "3d9beb058a41f2b06885a7c6e17120d6b1ec7e2d45d7eaa0e44156f44d46df8e"
NORMALIZE_DIGEST = "214471ffb40a672dc4d8cfbcbce88e4df384006c4c5caeca1c8919e230af0549"
NORMALIZE_RANGE_DIGEST = "a98d7448dde3b80e50378820f8596a6f8a46d53a954f96c294e12af19a99eac4"

FORBIDDEN_WORDS = (
    "sorry",
    "admit",
    "native_decide",
    "bv_decide",
    "axiom",
    "implemented_by",
    "extern",
    "unsafe",
)

TWO_CHAR_SYMS = ("==", "!=", "<=", ">=", "&&", "<<", ">>")
ONE_CHAR_SYMS = set("+-*^(),<>")
CMP_OPS = ("==", "!=", "<=", ">=", "<", ">")
LEAN_CMP = {
    "==": "=",
    "!=": "≠",
    "<": "<",
    "<=": "≤",
    ">": ">",
    ">=": "≥",
}
SMT_CMP = {
    "==": "=",
    "!=": "distinct",
    "<": "<",
    "<=": "<=",
    ">": ">",
    ">=": ">=",
}


def _parse_int_lit(text):
    clean = text.replace("_", "")
    if clean.startswith(("0x", "0X")):
        return int(clean[2:], 16)
    return int(clean, 10)


def lex(src):
    tokens = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        if c.isspace():
            i += 1
        elif c.isdigit():
            start = i
            while i < n and (src[i].isalnum() or src[i] == "_"):
                i += 1
            tokens.append(("INT", _parse_int_lit(src[start:i])))
        elif c.isalpha() or c == "_":
            start = i
            while i < n and (src[i].isalnum() or src[i] in "_."):
                i += 1
            tokens.append(("ID", src[start:i]))
        elif src[i : i + 2] in TWO_CHAR_SYMS:
            tokens.append(("SYM", src[i : i + 2]))
            i += 2
        elif c in ONE_CHAR_SYMS:
            tokens.append(("SYM", c))
            i += 1
        else:
            raise ValueError(f"unexpected character {c!r} in {src!r}")
    return tokens


class _Parser:
    def __init__(self, tokens, consts=None):
        self.t = tokens
        self.i = 0
        self.consts = consts or {}

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else None

    def eat(self, sym):
        if self.peek() == ("SYM", sym):
            self.i += 1
            return True
        return False

    def expect(self, sym):
        if not self.eat(sym):
            raise ValueError(f"expected {sym!r}, found {self.peek()!r}")

    def small(self):
        node = self.atom()
        if node[0] != "INT" or not (0 <= node[1] <= 100_000):
            raise ValueError(f"expected small integer literal, found {node!r}")
        return node[1]

    def boolean(self):
        left = self.cmp()
        while self.eat("&&"):
            right = self.cmp()
            left = ("AND", left, right)
        return left

    def cmp(self):
        left = self.shift()
        for op in CMP_OPS:
            if self.eat(op):
                right = self.shift()
                return ("CMP", op, left, right)
        return left

    def shift(self):
        left = self.sum()
        while True:
            if self.eat("<<"):
                left = ("SHL", left, self.small())
            elif self.eat(">>"):
                left = ("SHR", left, self.small())
            else:
                return left

    def sum(self):
        left = self.term()
        while True:
            if self.eat("+"):
                left = ("ADD", left, self.term())
            elif self.eat("-"):
                left = ("SUB", left, self.term())
            else:
                return left

    def term(self):
        left = self.unary()
        while self.eat("*"):
            left = ("MUL", left, self.unary())
        return left

    def unary(self):
        if self.eat("-"):
            return ("NEG", self.unary())
        return self.pow()

    def pow(self):
        base = self.atom()
        if self.eat("^"):
            exp = self.small()
            if base[0] != "INT":
                raise ValueError("base of ^ must be an integer literal")
            return ("INT", base[1] ** exp)
        return base

    def atom(self):
        tok = self.peek()
        if tok is None:
            raise ValueError("unexpected end of expression")
        kind, val = tok
        if kind == "INT":
            self.i += 1
            return ("INT", val)
        if kind == "ID":
            self.i += 1
            if val == "bits":
                self.expect("(")
                expr = self.sum()
                self.expect(",")
                width = self.small()
                self.expect(")")
                return ("BITS", expr, width)
            if val == "cong":
                self.expect("(")
                x = self.sum()
                self.expect(",")
                y = self.sum()
                self.expect(",")
                mod = self.pow()
                wit = self.sum() if self.eat(",") else None
                self.expect(")")
                if mod[0] != "INT" or mod[1] <= 0:
                    raise ValueError("cong modulus must be a positive integer literal")
                if wit is None:
                    return ("CONG", x, y, mod[1])
                return ("CONGBY", x, y, mod[1], wit)
            if val in self.consts:
                return ("INT", self.consts[val])
            return ("VAR", val)
        if kind == "SYM" and val == "(":
            self.i += 1
            expr = self.boolean()
            self.expect(")")
            return expr
        raise ValueError(f"unexpected token {tok!r}")


def parse_spec(src, consts=None):
    parser = _Parser(lex(src), consts)
    ast = parser.boolean()
    require(parser.i == len(parser.t), f"trailing input in {src!r}")
    return ast


def free_names(ast, out=None):
    if out is None:
        out = []
    tag = ast[0]
    if tag == "INT":
        pass
    elif tag == "VAR":
        if ast[1] not in out:
            out.append(ast[1])
    elif tag in ("NEG", "SHL", "SHR", "BITS"):
        free_names(ast[1], out)
    elif tag in ("ADD", "SUB", "MUL", "AND"):
        free_names(ast[1], out)
        free_names(ast[2], out)
    elif tag == "CMP":
        free_names(ast[2], out)
        free_names(ast[3], out)
    elif tag == "CONG":
        free_names(ast[1], out)
        free_names(ast[2], out)
    elif tag == "CONGBY":
        free_names(ast[1], out)
        free_names(ast[2], out)
        free_names(ast[4], out)
    else:
        raise ValueError(f"unknown AST node {tag!r}")
    return out


def _lean_ident(name):
    require(bool(re.fullmatch(r"[A-Za-z0-9_]+", name)), f"unsafe spec name {name!r}")
    return f"v_{name}"


def _lean_lit(val):
    if val < 0:
        return f"(-{-val} : Int)"
    return f"({val} : Int)"


def to_lean_int(ast, obj="s"):
    tag = ast[0]
    if tag == "INT":
        return _lean_lit(ast[1])
    if tag == "VAR":
        return f"{obj}.{_lean_ident(ast[1])}"
    if tag == "NEG":
        return f"(-{to_lean_int(ast[1], obj)})"
    if tag == "ADD":
        return f"({to_lean_int(ast[1], obj)} + {to_lean_int(ast[2], obj)})"
    if tag == "SUB":
        return f"({to_lean_int(ast[1], obj)} - {to_lean_int(ast[2], obj)})"
    if tag == "MUL":
        return f"({to_lean_int(ast[1], obj)} * {to_lean_int(ast[2], obj)})"
    if tag == "SHL":
        return f"({to_lean_int(ast[1], obj)} * {_lean_lit(1 << ast[2])})"
    if tag == "SHR":
        return f"({to_lean_int(ast[1], obj)} / {_lean_lit(1 << ast[2])})"
    if tag == "BITS":
        return f"({to_lean_int(ast[1], obj)} % {_lean_lit(1 << ast[2])})"
    raise ValueError(f"expected integer AST node, found {tag!r}")


def to_lean_prop(ast, obj="s"):
    tag = ast[0]
    if tag == "CMP":
        op = LEAN_CMP[ast[1]]
        return f"({to_lean_int(ast[2], obj)} {op} {to_lean_int(ast[3], obj)})"
    if tag == "AND":
        return f"({to_lean_prop(ast[1], obj)} ∧ {to_lean_prop(ast[2], obj)})"
    if tag == "CONG":
        return f"(({to_lean_int(ast[1], obj)} - {to_lean_int(ast[2], obj)}) % {_lean_lit(ast[3])} = 0)"
    if tag == "CONGBY":
        return f"({to_lean_int(ast[1], obj)} - {to_lean_int(ast[2], obj)} = {_lean_lit(ast[3])} * {to_lean_int(ast[4], obj)})"
    raise ValueError(f"expected boolean AST node, found {tag!r}")


def _smt_name(name):
    out = "".join(c if c.isalnum() or c == "_" else "_" for c in name)
    return f"v_{out}"


def _smt_lit(val):
    return f"(- {-val})" if val < 0 else str(val)


def to_smt_int(ast):
    tag = ast[0]
    if tag == "INT":
        return _smt_lit(ast[1])
    if tag == "VAR":
        return _smt_name(ast[1])
    if tag == "NEG":
        return f"(- {to_smt_int(ast[1])})"
    if tag == "ADD":
        return f"(+ {to_smt_int(ast[1])} {to_smt_int(ast[2])})"
    if tag == "SUB":
        return f"(- {to_smt_int(ast[1])} {to_smt_int(ast[2])})"
    if tag == "MUL":
        return f"(* {to_smt_int(ast[1])} {to_smt_int(ast[2])})"
    if tag == "SHL":
        return f"(* {to_smt_int(ast[1])} {1 << ast[2]})"
    if tag == "SHR":
        return f"(div {to_smt_int(ast[1])} {1 << ast[2]})"
    if tag == "BITS":
        return f"(mod {to_smt_int(ast[1])} {1 << ast[2]})"
    if tag == "CMP":
        return f"({SMT_CMP[ast[1]]} {to_smt_int(ast[2])} {to_smt_int(ast[3])})"
    if tag == "AND":
        return f"(and {to_smt_int(ast[1])} {to_smt_int(ast[2])})"
    if tag == "CONG":
        return f"(= (mod (- {to_smt_int(ast[1])} {to_smt_int(ast[2])}) {ast[3]}) 0)"
    if tag == "CONGBY":
        return f"(= (- {to_smt_int(ast[1])} {to_smt_int(ast[2])}) (* {ast[3]} {to_smt_int(ast[4])}))"
    raise ValueError(f"unknown AST node {tag!r}")


def signed_ast(expr, width):
    return ("SUB", expr, ("SHL", ("SHR", expr, width - 1), width))


def imul_product_ast(name, x_ast, y_ast):
    """Exact stage.rs:565-584 signed 128-bit product equation for kind == 'imul'."""
    return (
        "CMP",
        "==",
        signed_ast(("VAR", name), 128),
        ("MUL", signed_ast(x_ast, 64), signed_ast(y_ast, 64)),
    )


def extract_target(target):
    """Extract variables, widths, stages, products, preconditions, and goals."""
    require(not target.get("constants"), "unexpected constants in target")
    require(not target.get("lemmas"), "unexpected lemmas in staged target")
    vars_w = {}

    def record(name, bits):
        require(bool(re.fullmatch(r"[A-Za-z0-9_]+", name)), f"unsafe variable {name!r}")
        if name in vars_w:
            require(vars_w[name] == bits, f"width mismatch for {name}")
        else:
            vars_w[name] = bits

    for arg in target.get("args", []):
        if "scalar" in arg:
            record(arg["scalar"], arg.get("bits", 64))
    for val in target.get("values", []):
        record(val["name"], val["bytes"] * 8)

    top_pre = [parse_spec(p) for p in target.get("preconditions", [])]
    stages = []
    for st in target.get("stages", []):
        require(not st.get("taps"), f"unexpected taps in stage {st['name']}")
        require(not st.get("flags"), f"unexpected flags in stage {st['name']}")
        for reg in st.get("entry_regs", []) + st.get("exit_regs", []):
            record(reg["name"], 64)
        for mem in st.get("entry_mem", []) + st.get("exit_mem", []):
            record(mem["name"], mem["bytes"] * 8)
        prods = []
        for pr in st.get("products", []):
            require(pr.get("kind") == "imul", f"unexpected product kind in {st['name']}: {pr}")
            record(pr["name"], 128)
            x_ast = parse_spec(pr["x"])
            y_ast = parse_spec(pr["y"])
            prods.append((pr["name"], imul_product_ast(pr["name"], x_ast, y_ast)))
        pres = [parse_spec(p) for p in st.get("preconditions", [])]
        posts = [parse_spec(p) for p in st.get("postconditions", [])]
        stages.append({
            "name": st["name"],
            "pres": pres,
            "prods": prods,
            "posts": posts,
        })

    comp_post = [parse_spec(p) for p in target["composition"]["postconditions"]]

    # Every free name in every formula must be a declared variable of this target.
    all_asts = list(top_pre) + list(comp_post)
    for st in stages:
        all_asts.extend(st["pres"])
        all_asts.extend(ast for _, ast in st["prods"])
        all_asts.extend(st["posts"])
    for ast in all_asts:
        for name in free_names(ast):
            require(name in vars_w, f"undeclared variable {name!r} in target {target['id']}")

    return {
        "id": target["id"],
        "vars": vars_w,
        "top_pre": top_pre,
        "stages": stages,
        "comp_post": comp_post,
    }


def _emit_prop_struct(name, var_type, fields):
    lines = [f"structure {name} (s : {var_type}) : Prop where"]
    if not fields:
        lines.append("  trivial : True")
    else:
        for fname, prop in fields:
            lines.append(f"  {fname} : {prop}")
    lines.append("")
    return "\n".join(lines)


def _emit_var_type(type_name, var_names):
    lines = [
        f"structure {type_name} where",
        "  val : Nat → Int",
        "",
    ]
    for idx, name in enumerate(var_names):
        lines.append(f"abbrev {type_name}.{_lean_ident(name)} (s : {type_name}) : Int := s.val {idx}")
    lines.append("")
    return "\n".join(lines)


def _emit_chunked_prop_struct(name, var_type, fields, chunk_size=32):
    if len(fields) <= chunk_size:
        return _emit_prop_struct(name, var_type, fields)
    chunks = [fields[i : i + chunk_size] for i in range(0, len(fields), chunk_size)]
    parts = []
    top_fields = []
    for ci, chunk in enumerate(chunks):
        cname = f"{name}_Part{ci}"
        parts.append(_emit_prop_struct(cname, var_type, chunk))
        top_fields.append((f"part_{ci}", f"{cname} s"))
    parts.append(_emit_prop_struct(name, var_type, top_fields))
    return "\n".join(parts)


def emit_normalize_spec(norm_target, range_target):
    """Emit NormalizeSpec.lean deterministically from normalize & normalize_range JSON."""
    n = extract_target(norm_target)
    r = extract_target(range_target)
    require(n["vars"] == r["vars"], "normalize and normalize_range variable sets differ")
    require(len(n["stages"]) == 3 and len(r["stages"]) == 3, "expected 3 normalize stages")
    for s1, s2 in zip(n["stages"], r["stages"]):
        require(s1 == s2, f"stage mismatch between normalize and normalize_range: {s1['name']}")
        require(not s1["pres"] and not s1["prods"], f"unexpected pres/prods in {s1['name']}")

    out = [
        "-- Generated mechanically from IronProof 6d4ccc2 targets:",
        "--   ironcrypto.ic-ec.fe64.inv.normalize.json",
        "--   ironcrypto.ic-ec.fe64.inv.normalize_range.json",
        "-- Verified byte-for-byte by compose_spec.py; pure Lean core Int definitions.",
        "",
        "namespace Fe64.Spec",
        "",
        _emit_var_type("NormVars", list(n["vars"].keys())),
    ]

    bound_fields = [
        (f"b_{name}", f"((0 : Int) ≤ s.{_lean_ident(name)} ∧ s.{_lean_ident(name)} < {_lean_lit(1 << bits)})")
        for name, bits in n["vars"].items()
    ]
    out.append(_emit_chunked_prop_struct("NormBounds", "NormVars", bound_fields))

    stage_fields = []
    for st in n["stages"]:
        for i, ast in enumerate(st["posts"]):
            stage_fields.append((f"{st['name']}_{i}", to_lean_prop(ast)))
    out.append(_emit_chunked_prop_struct("NormStagePosts", "NormVars", stage_fields))

    norm_pre_fields = [(f"pre_{i}", to_lean_prop(ast)) for i, ast in enumerate(n["top_pre"])]
    out.append(_emit_chunked_prop_struct("NormalizePre", "NormVars", norm_pre_fields))

    norm_goal_fields = [(f"g_{i}", to_lean_prop(ast)) for i, ast in enumerate(n["comp_post"])]
    out.append(_emit_chunked_prop_struct("NormalizeGoals", "NormVars", norm_goal_fields))

    range_pre_fields = [(f"pre_{i}", to_lean_prop(ast)) for i, ast in enumerate(r["top_pre"])]
    out.append(_emit_chunked_prop_struct("NormalizeRangePre", "NormVars", range_pre_fields))

    range_goal_fields = [(f"g_{i}", to_lean_prop(ast)) for i, ast in enumerate(r["comp_post"])]
    out.append(_emit_chunked_prop_struct("NormalizeRangeGoals", "NormVars", range_goal_fields, chunk_size=24))

    out.append("end Fe64.Spec")
    out.append("")
    return "\n".join(out)


def emit_round_spec(round_target):
    """Emit RoundSpec.lean deterministically from round.json with strict stage scopes."""
    r = extract_target(round_target)
    require(len(r["stages"]) == 75, "expected 75 stages in round target")
    require(len(r["comp_post"]) == 461, "expected 461 composition goals in round target")

    out = [
        "-- Generated mechanically from IronProof 6d4ccc2 target:",
        "--   ironcrypto.ic-ec.fe64.inv.round.json",
        "-- Verified byte-for-byte by compose_spec.py; pure Lean core Int definitions.",
        "",
        "namespace Fe64.Spec",
        "",
        _emit_var_type("RoundVars", list(r["vars"].keys())),
    ]

    bound_fields = [
        (f"b_{name}", f"((0 : Int) ≤ s.{_lean_ident(name)} ∧ s.{_lean_ident(name)} < {_lean_lit(1 << bits)})")
        for name, bits in r["vars"].items()
    ]
    out.append(_emit_chunked_prop_struct("RoundBounds", "RoundVars", bound_fields, chunk_size=32))

    entry_fields = [(f"pre_{i}", to_lean_prop(ast)) for i, ast in enumerate(r["top_pre"])]
    out.append(_emit_chunked_prop_struct("RoundEntryPre", "RoundVars", entry_fields, chunk_size=32))

    # Per-stage preconditions, products, and postconditions.
    for si, st in enumerate(r["stages"]):
        pre_fields = [(f"p_{i}", to_lean_prop(ast)) for i, ast in enumerate(st["pres"])]
        out.append(_emit_chunked_prop_struct(f"Stage{si}Pre", "RoundVars", pre_fields, chunk_size=40))
        if st["prods"]:
            prod_fields = [(f"m_{name}", to_lean_prop(ast)) for name, ast in st["prods"]]
            out.append(_emit_chunked_prop_struct(f"Stage{si}Prods", "RoundVars", prod_fields, chunk_size=32))
        post_fields = [(f"q_{i}", to_lean_prop(ast)) for i, ast in enumerate(st["posts"])]
        out.append(_emit_chunked_prop_struct(f"Stage{si}Post", "RoundVars", post_fields, chunk_size=40))

    # Chained strict stage.rs scope for stage k:
    # Stage0Scope has bounds, entry, and Stage0Prods (if any).
    # Stage{k}Scope has prev : Stage{k-1}Scope, post : Stage{k-1}Post, and Stage{k}Prods (if any).
    for si, st in enumerate(r["stages"]):
        if si == 0:
            scope_fields = [
                ("bounds", "RoundBounds s"),
                ("entry", "RoundEntryPre s"),
            ]
        else:
            scope_fields = [
                ("prev", f"Stage{si - 1}Scope s"),
                ("post", f"Stage{si - 1}Post s"),
            ]
        if st["prods"]:
            scope_fields.append(("prods", f"Stage{si}Prods s"))
        out.append(_emit_prop_struct(f"Stage{si}Scope", "RoundVars", scope_fields))

    # Full scope after all 75 stages.
    out.append(_emit_prop_struct("RoundFullScope", "RoundVars", [
        ("prev", "Stage74Scope s"),
        ("post", "Stage74Post s"),
    ]))

    # Combined stage precondition obligation across all 75 stages.
    all_pre_fields = [
        (f"s_{si}", f"(Stage{si}Scope s → Stage{si}Pre s)")
        for si in range(len(r["stages"]))
    ]
    out.append(_emit_chunked_prop_struct("RoundStagePres", "RoundVars", all_pre_fields, chunk_size=25))

    # Final 461 composition goals, chunked into balanced Prop structures.
    comp_fields = [(f"g_{i}", to_lean_prop(ast)) for i, ast in enumerate(r["comp_post"])]
    out.append(_emit_chunked_prop_struct("RoundFinalGoals", "RoundVars", comp_fields, chunk_size=32))

    out.append("end Fe64.Spec")
    out.append("")
    return "\n".join(out)


def check_forbidden(path):
    """Reject any forbidden token (matching ironproof-cert intlean::FORBIDDEN)."""
    text = Path(path).read_text(encoding="utf-8")
    words = set(re.split(r"[^A-Za-z0-9_]+", text))
    found = [w for w in FORBIDDEN_WORDS if w in words]
    require(not found, f"forbidden token(s) {found} in {path}")


def pinned_json(path, digest):
    text = Path(path).read_text(encoding="utf-8")
    actual = hashlib.sha256(text.encode()).hexdigest()
    require(actual == digest, f"{path} changed ({actual} != {digest})")
    return json.loads(text)


def check_targets(ironproof_root, proof_dir):
    """Verify NormalizeSpec.lean and RoundSpec.lean match the pinned 6d4ccc2 JSONs."""
    targets = Path(ironproof_root) / "ontology/targets"
    proof_dir = Path(proof_dir)
    round_t = pinned_json(targets / (PREFIX + "round.json"), ROUND_DIGEST)
    norm_t = pinned_json(targets / (PREFIX + "normalize.json"), NORMALIZE_DIGEST)
    range_t = pinned_json(targets / (PREFIX + "normalize_range.json"), NORMALIZE_RANGE_DIGEST)

    expected_norm = emit_normalize_spec(norm_t, range_t)
    actual_norm = (proof_dir / "NormalizeSpec.lean").read_text(encoding="utf-8")
    require(actual_norm == expected_norm, "NormalizeSpec.lean differs from pinned normalize targets")

    expected_round = emit_round_spec(round_t)
    actual_round = (proof_dir / "RoundSpec.lean").read_text(encoding="utf-8")
    require(actual_round == expected_round, "RoundSpec.lean differs from pinned round target")
    return round_t, norm_t, range_t


def cross_check_smt2(round_target, smt2_text):
    """Verify every QF_NIA goal in the archived round .smt2 matches to_smt_int."""
    r = extract_target(round_target)
    known = set()
    for ast in r["top_pre"]:
        known.add(to_smt_int(ast))
    for st in r["stages"]:
        for ast in st["pres"]:
            known.add(to_smt_int(ast))
        for _, ast in st["prods"]:
            known.add(to_smt_int(ast))
        for ast in st["posts"]:
            known.add(to_smt_int(ast))
    for ast in r["comp_post"]:
        known.add(to_smt_int(ast))

    # Walk every QF_NIA query block and check its negated goal (last assertion)
    # when it has no abstracted atoms (a0, a1, ...).
    blocks = smt2_text.split("(set-logic QF_NIA)\n")[1:]
    checked_goals = 0
    matched_goals = 0
    checked_bounds = 0
    for blk in blocks:
        end = blk.find("(check-sat)")
        require(end >= 0, "unterminated QF_NIA block")
        lines = [ln.strip() for ln in blk[:end].splitlines() if ln.strip()]
        asserts = [ln[8:-1] for ln in lines if ln.startswith("(assert ") and ln.endswith(")")]
        require(asserts, "empty QF_NIA query")
        # Check variable range bounds match our declared variable widths
        for a in asserts[:-1]:
            m = re.fullmatch(r"\(and \(<= 0 v_([A-Za-z0-9_]+)\) \(< v_([A-Za-z0-9_]+) (\d+)\)\)", a)
            if m and m.group(1) == m.group(2) and m.group(1) in r["vars"]:
                require(int(m.group(3)) == (1 << r["vars"][m.group(1)]),
                        f"bound mismatch for {m.group(1)}")
                checked_bounds += 1
        goal_not = asserts[-1]
        require(goal_not.startswith("(not ") and goal_not.endswith(")"), "expected negated goal")
        goal = goal_not[5:-1]
        # Skip queries where stage.rs abstracted subexpressions into fresh unbounded atoms.
        decls = [ln[15:-5] for ln in lines if ln.startswith("(declare-const ") and ln.endswith(" Int)")]
        if all(d.startswith("v_") and d[2:] in r["vars"] for d in decls):
            checked_goals += 1
            require(goal in known, f"unmatched QF_NIA goal: {goal[:120]}")
            matched_goals += 1
    return len(blocks), checked_goals, matched_goals, checked_bounds
