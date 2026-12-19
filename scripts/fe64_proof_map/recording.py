"""Audit the IronProof v0.11.0 x86-64 recording. No solver is run here."""
import ast
from collections import Counter
import hashlib
import json
import listing
import re
import struct
from pathlib import Path

ROUND = "49f8d7e1fa5f9f5de7175cda2d12440abf4b137f6c80b10a550c506b0179c580"
CALLER = "366401bd8e6db961c5c48fe77e46e910b7fd5f4b216ddc36f790d6f0cffe9cfb"
LISTING = "6b3ea959129ed239ee1d719d0cd5d3c83d3883d60eb06465f21cdf796159ce13"
PREFIX = "ironcrypto.ic-ec.fe64.inv."


def require(ok, message):
    if not ok:
        raise ValueError(message)


def translate(asm):
    """Lower only this straight-line prologue. Reject unknown instructions.

    The sums use an unbounded temporary before extracting word and carry.
    MOV preserves carry. The only ADCs here add zero plus carry. The two
    complementary ANDs have disjoint bits, so OR reduces to addition.
    """
    lines = asm.splitlines()
    start = lines.index("ct_fe64_invert:")
    end = lines.index(".Lfunc_end92:", start)
    code = [" ".join(s.split()) for s in lines[start+1:end]
            if s.strip() and not s.strip().startswith((".", "#"))]
    first = next(i for i, ins in enumerate(code) if ins.startswith("call "))
    call = code[first]
    require(call.endswith("4fe643inv5round") and
            code[first-1:first+19] == ["mov rdi, r14", call]*10 and
            sum(s.startswith("call ") for s in code) == 10, "wrong round call sequence")
    require(code[:5] == ["push r15", "push r14", "push r12", "push rbx", "sub rsp, 168"]
            and code[first-2] == "mov r14, rsp", "unexpected stack frame")
    stack = {}
    regs = {}
    mask = {}
    carry = None
    output = ["def loaded (a b c d : ℤ) : Registers :="]

    def bind(expr):
        name = f"v{len(output)}"
        output.append(f"  let {name} : ℤ := {expr}")
        return name

    for ins in code[5:first-2]:
        op, args = ins.split(" ", 1)
        dst, *src = args.split(", ")
        read = re.fullmatch(r"qword ptr \[rsi(?: \+ (\d+))?\]", src[0]) if src else None
        store = re.fullmatch(r"(xmmword|qword) ptr \[rsp(?: \+ (\d+))?\]", dst)
        if ins == "mov rbx, rdi":
            continue  # preserve the caller's output pointer
        if op == "mov" and read:
            offset = int(read[1] or 0)
            require(offset in (0, 8, 16, 24) and "rsi" not in regs, "input offset")
            regs[dst] = "abcd"[offset//8]
        elif op == "movabs":
            mask[dst] = {2**63-1: 63, 2**62-1: 62}[int(src[0])]
        elif ins == "xorps xmm0, xmm0":
            regs[dst] = ("0", "0")
        elif op == "movups" and dst == "xmm0":
            label, _, off = src[0].removeprefix("xmmword ptr [rip + ").rstrip("]").partition("+")
            data = lines[lines.index(label + ":")+1].strip()
            require(data.startswith(".asciz"), "unknown modulus object")
            raw = ast.literal_eval("b" + data.split(None, 1)[1]) + b"\x00"
            regs[dst] = tuple(map(str, struct.unpack_from("<qq", raw, int(off or 0))))
        elif op in ("mov", "movaps") and store:
            offset = int(store[2] or 0)
            value = regs.get(src[0], src[0])
            items = (value,) if store[1] == "qword" else value
            for i, entry in enumerate(items):
                require(re.fullmatch(r"-?\d+|v\d+", entry), "unexpected state store")
                stack[offset+8*i] = entry
        elif op == "mov":
            regs[dst] = regs[src[0]]
        elif op in ("add", "adc"):
            require((op == "add" and src == ["19"]) or
                    (op == "adc" and src == ["0"] and carry), "unexpected addend")
            addend = "19" if op == "add" else carry
            total = bind(f"{regs[dst]} + {addend}")
            regs[dst], carry = bind(f"{total} % 2^64"), f"{total} / 2^64"
        elif op == "and" and src[0] in mask:
            regs[dst] = bind(f"{regs[dst]} % 2^{mask[src[0]]}")
        elif op == "shr":
            regs[dst] = bind(f"{regs[dst]} / 2^{int(src[0])}")
        elif ins == "neg rdi":
            select = f"{regs[dst]} = 1"
            regs[dst] = "take"
        elif ins == "not rdi" and regs[dst] == "take":
            regs[dst] = "keep"
        elif op == "and":
            left, right = regs[dst], regs[src[0]]
            if left == "keep":
                left, right = right, left
            require(right in ("take", "keep"), "unexpected mask")
            regs[dst] = (right, left)
        elif op == "or":
            keep, take = regs[dst], regs[src[0]]
            require(keep[0] == "keep" and take[0] == "take", "noncomplementary masks")
            regs[dst] = bind(f"if {select} then {take[1]} else {keep[1]}")
        elif op == "shld":
            shift = int(src[1])
            regs[dst] = bind(f"({regs[dst]}*{2**shift} + {regs[src[0]]}/2^{64-shift}) % 2^64")
        else:
            raise ValueError(f"unmodelled instruction {ins}")
    require(set(stack) == set(range(0, 168, 8)), "incomplete initial state")

    def row(offset):
        return "limbs " + " ".join(f"({v})" if v.startswith("-") else v
                                   for v in (stack[offset+i*8] for i in range(5)))

    output.append(f"  ⟨⟨{stack[160]}, {row(80)}, {row(120)}⟩, {row(0)}, {row(40)}⟩")
    return "\n".join(output)


def check_trace(text, queries, attempts):
    """Every inconclusive composition must be retried on the same formula."""
    next_id = 1
    pending = None
    for line in text.splitlines():
        if line.startswith("composition: final "):
            require(pending and "asked again" in line, "unexpected retry")
            continue
        match = re.fullmatch(r"(query|composition) (\d+)(.*): \d+ ms, (unsat|unknown)", line)
        require(match and int(match[2]) == next_id, "missing or failed query")
        require((match[1] == "query") == (next_id <= queries), "wrong query type")
        if pending:
            require(match[3] == pending and match[4] == "unsat", "unresolved retry")
        if match[4] == "unknown":
            require(match[1] == "composition", "unconfirmed bit vector")
            pending = match[3]
        else:
            pending = None
        next_id += 1
    require(not pending and next_id == attempts+1, "incomplete trace")


def check_round(target, details):
    stages = [s for s in details if re.match(r"stage \w+: \d+ postcondition", s)]
    require(len(stages) == len(target["stages"]) == 75, "missing stage")
    for stage, log in zip(target["stages"], stages):
        name = stage["name"]
        count = len(stage["postconditions"])
        require(log.startswith(f"stage {name}: {count} postcondition(s) proved on 1 path(s)"),
                f"stage mismatch at {name}")
    conclusions = []
    for line in details:
        if line.startswith("composition") and ": final " in line:
            formula = line.split(": final ", 1)[1]
            result = re.split(r" follows \(| decided by normalisation \(| is a hypothesis ", formula)
            require(len(result) == 2, "unrecognized round conclusion")
            conclusions.append(result[0])
    require(len(conclusions) == 461 and
            Counter(conclusions) == Counter(target["composition"]["postconditions"]),
            "round conclusions differ")
    offsets = {(v["name"], v["when"]): v["offset"] for v in target["values"]}
    for when, suffix in (("entry", ""), ("exit", "o")):
        for i, row in enumerate("defg"):
            for j in range(5):
                require(offsets[row+suffix+str(j), when] == 40*i+8*j, "limb offset mismatch")
        require(offsets["zeta" if not suffix else "zeta_out", when] == 160, "zeta offset")


def check_steps(asm, source):
    """Match the three inline blocks to cmovStep, including all flag uses."""
    code = asm.splitlines()
    start = next(i for i, s in enumerate(code) if s.endswith("4fe643inv5round:"))
    end = code.index(".Lfunc_end437:", start)
    body = [s.strip() for s in code[start:end]]
    starts = [i for i, s in enumerate(body) if s == "#APP"]
    require(len(starts) == body.count("#NO_APP") == 3, "expected three inline batches")
    # Each step writes the other triple. After 20 steps the inputs hold
    # the results. The last two registers are temporary in both directions.
    layouts = [
        ("r11", "rcx", "rax", "r9", "rdx", "rsi", "r8", "r10"),
        ("rsi", "r12", "r8", "r13", "rcx", "r11", "rbp", "rbx"),
        ("r9", "r13", "r10", "r15", "rax", "rbx", "r14", "r8"),
    ]
    batches = []
    for i, (z, f, g, nz, nf, ng, minus, dec) in zip(starts, layouts):
        actual = [" ".join(s.split()) for s in body[i+1:body.index("#NO_APP", i)] if s]
        expected = [".p2align 6"]
        for _ in range(20):
            expected.extend([
                f"lea {ng}, [{g} + {f}]", f"mov {minus}, {g}", f"sub {minus}, {f}",
                f"mov {nz}, -2", f"sub {nz}, {z}", f"lea {dec}, [{z} - 1]", f"mov {nf}, {f}",
                f"test {z}, {z}", f"cmovs {ng}, {minus}", f"cmovs {nf}, {g}",
                f"cmovns {nz}, {dec}", f"test {g}, 1", f"cmove {ng}, {g}",
                f"cmove {nf}, {f}", f"cmove {nz}, {dec}", f"sar {ng}",
            ])
            z, f, g, nz, nf, ng = nz, nf, ng, z, f, g
        require(actual == expected, "packed instruction or register mismatch")
        batches.append(((z, f, g, nz, nf, ng, minus, dec), actual[1:]))
    require("""def cmovStep (w : State) : State :=
  let plus := wrap (w.g + w.f)
  let minus := wrap (w.g - w.f)
  let swapZ := wrap (-2 - w.z)
  let nextZ := wrap (w.z - 1)
  let g := if w.z < 0 then minus else plus
  let f := if w.z < 0 then w.g else w.f
  let z := if 0 ≤ w.z then nextZ else swapZ
  let even := w.g % 2 = 0
  ⟨if even then nextZ else z, if even then w.f else f, (if even then wrap w.g else g) / 2⟩""" in source, "packed step translation differs from Lean")
    return batches


def check_listing(asm):
    entry = Path(__file__).with_name("Entry.lean").read_text(encoding="utf-8")
    require(translate(asm) in entry, "entry translation differs from Lean")
    batches = check_steps(asm, Path(__file__).with_name("Select.lean").read_text(encoding="utf-8"))
    return listing.check(asm, batches)


def pinned_listing(path):
    asm = path.read_bytes()
    require(hashlib.sha256(asm).hexdigest() == LISTING, "unexpected release listing")
    caller, body = check_listing(asm.decode())
    print(f"Listing matched {caller} caller and {body} round instructions")
    return asm.decode()


def audit(directory, root):
    pinned_listing(directory / "ct-audit.x86_64.intel.s")
    for name, key, action in (("invert", CALLER, "prove"), ("round", ROUND, "reuse")):
        plan, = json.loads((directory / f"{name}-plan.json").read_bytes())["plan"]
        require((plan["target"], plan["action"], plan["key"]) == (PREFIX+name, action, key),
                "unexpected proof plan")
        result = json.loads((directory / "check-cache" / (key+".json")).read_bytes())
        require(result["key"] == key and result["status"] == "proved"
                and result["obligation"] == "functional" and result["counterexample"] is None,
                "missing functional result")
        if name == "round":
            target = root / "ontology/targets" / (PREFIX+"round.json")
            check_round(json.loads(target.read_bytes()), result["details"])
        else:
            require(result["queries"] == 266 and "10 lemma use(s)" in result["summary"],
                    "wrong caller result")
    for name, queries, attempts in (("invert", 266, 266), ("normalize", 15, 25),
                                    ("normalize_range", 15, 50)):
        log = (directory / (name+".log")).read_text(encoding="utf-8")
        require(log.startswith(PREFIX+name+"  (ct_fe64_invert)") and
                f"cross-check: {queries} unsat answer(s) from bitwuzla confirmed by z3" in log and
                log.strip().endswith("proved results: 0 certified, 1 uncertified"), "proof log")
        check_trace((directory / (name+".trace")).read_text(encoding="utf-8"), queries, attempts)
    print("Recording matched: entry, ten calls, 60 packed steps, 75 stages, 461 conclusions, 296 confirmations")
