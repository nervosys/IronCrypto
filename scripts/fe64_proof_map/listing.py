"""Check the data flow of the two pinned, straight-line x86-64 functions.

This is a small trusted translator for this listing, not a general emulator.
Words are symbolic expressions modulo 2^64. Paired low/high expressions
denote arithmetic modulo 2^128, with signed interpretation at IMUL and SAR.
Keep the two domains apart until a mask, shift or low-word multiply.
"""
import re

B = 1 << 20
R = 1 << 62


def require(ok, message):
    if not ok:
        raise ValueError(message)


def tag(expr):
    return expr[0] if isinstance(expr, tuple) else None


def add(*terms):
    # Addition in either word ring is associative and commutative.
    flat = []
    for t in terms:
        flat.extend(t[1:] if tag(t) == "+" else [t])
    return ("+", *sorted(flat, key=repr))


def neg(t):
    return t[1] if tag(t) == "-" else ("-", t)


def mul(x, y):
    if tag(x) == "-":
        return neg(mul(x[1], y))
    if tag(y) == "-":
        return neg(mul(x, y[1]))
    return ("*", *sorted((x, y), key=repr))


def lo(t):
    return ("lo", t)


def hi(t):
    return ("hi", t)


def mask(t):
    return ("mask62", t)


def product(a, b):
    u, v, q, r = a
    x, y, s, t = b
    return (add(mul(u, x), mul(v, s)), add(mul(u, y), mul(v, t)),
            add(mul(q, x), mul(r, s)), add(mul(q, y), mul(r, t)))


def low20(t):
    if tag(t) == "low32":
        t = t[1]
    # SHR and SAR agree on the next 20 bits.
    if tag(t) == "shr20":
        t = ("sar20", t[1])
    return ("low20", t)


def expected_row(u, v, left, right):
    """Construct exactly the five projections of Listing.stored."""
    def dot(i):
        return add(mul(u, left+str(i)), mul(v, right+str(i)))

    s = dot(0)
    end = dot(4)
    if left == "d":
        m = add(("select", left+"4", u), ("select", right+"4", v))
        cancel = mask(add(mul(4126245384908715493, lo(s)), m))
        k = add(m, neg(cancel))
        s = add(s, mul(-19, k))
        end = add(end, mul(128, k))
    out = []
    for term in (dot(1), dot(2), dot(3), end):
        s = add(("carry", s), term)
        out.append(mask(s))
    return [*out, ("carry", s)]


def instructions(asm, symbol, end):
    lines = asm.splitlines()
    start = lines.index(symbol+":")
    stop = lines.index(end+":", start)
    return [" ".join(s.split()).replace("qword ptr ", "") for s in lines[start+1:stop]
            if s.strip() and not s.strip().startswith((".", "#"))]


def base(r):
    if r in ("eax", "ebx", "ecx", "edx"):
        return "r" + r[1:]
    return r[:-1] if re.fullmatch(r"r\d+d", r) else r


def layout(row, i):
    return "defg".index(row)*40 + i*8


class Round:
    """Symbolically follow registers, spills and state aliases across the round."""
    def __init__(self):
        self.reg = {"rdi": "state"}
        self.slots = {layout(r, i): r+str(i) for r in "defg" for i in range(5)}
        self.slots[160] = "z0"
        self.writes = set()
        self.flag = None
        self.decode = {}

    def location(self, arg):
        found = re.fullmatch(r"\[(rdi|rsp)(?: ([+-]) (\d+))?\]", arg)
        if not found:
            return self.reg, base(arg)
        reg, sign, n = found.groups()
        offset = int(n or 0) * (-1 if sign == "-" else 1)
        if reg == "rsp":
            require(-128 <= offset < 0 and offset % 8 == 0, "round spill")
            return self.reg, offset
        require(self.reg[reg] == "state" and offset in self.slots, "round address")
        return self.slots, offset

    def read(self, arg):
        if re.fullmatch("-?[0-9]+", arg):
            return int(arg)
        area, index = self.location(arg)
        require(index in area, f"unbound round operand {arg}")
        return area[index]

    def step(self, ins):
        op, args = ins.split(" ", 1)
        dst, *src = args.split(", ")
        area, index = self.location(dst)
        if area is self.slots:
            require(op == "mov" and index not in self.writes, "unexpected round write")
            self.writes.add(index)
        if op in ("mov", "movabs"):
            value = self.read(src[0])
            require((base(dst) == dst) == (base(src[0]) == src[0]), "move width")
            area[index] = value if base(dst) == dst else ("low32", value)
            return
        if op == "lea":
            m = re.fullmatch(r"\[(\w+) \+ 1048576\]", src[0])
            require(m and base(dst) == dst, "round LEA")
            area[index] = add(self.read(m[1]), B)
            return
        x = self.read(dst)
        y = self.read(src[0]) if src else None
        if base(dst) != dst:
            require(op == "and" and y == B-1, "narrow round operation")
        require(not src or base(src[0]) == src[0], "narrow round source")
        previous, self.flag = self.flag, None
        if op == "imul" and not src:
            w = mul(self.reg["rax"], x)
            self.reg["rax"], self.reg["rdx"] = lo(w), hi(w)
            return
        if op == "imul":
            t = mul(x, y)
        elif op == "add" and tag(x) == tag(y) == "lo":
            self.flag = (x[1], y[1])
            t = lo(add(*self.flag))
        elif op == "adc":
            require(previous and (x, y) == tuple(map(hi, previous)), "unpaired ADC")
            t = hi(add(*previous))
        elif op == "add":
            t = add(x, y)
        elif op == "neg":
            t = neg(x)
        elif op == "sub" and tag(x) == "aligned":
            require(x[1] == add(y, B), "unpack low field")
            t = ("negativeField", y)
        elif op == "sub":
            t = add(x, neg(y))
        elif op == "and" and y == -2*B:
            t = ("aligned", x)
        elif op == "and" and y == B-1:
            t = low20(x)
        elif op == "and" and y == R-1:
            t = mask(x[1] if tag(x) == "lo" else x)
        elif op == "and" and x == R-1 and tag(y) == "lo":
            t = mask(y[1])
        elif op == "and" and tag(x) == "sign":
            t = ("select", x[1], y)
        elif op == "or" and tag(x) == "low20" and y in (-B*2**21, -B*2**42):
            t = ("seed", x, y)
        elif op == "sar" and y == 21:
            t = ("sar21", x)
        elif op in ("shr", "sar") and y == 20:
            t = (op+"20", x)
        elif op == "sar" and y == 63:
            t = ("sign", x)
        elif op == "sar" and y == 62 and tag(x) == "hi":
            t = hi(("carry", x[1]))
        elif op == "shrd" and src[1:] == ["62"] and tag(x) == "lo" and y == hi(x[1]):
            t = lo(("carry", x[1]))
        elif op == "shld" and src[1:] == ["2"] and tag(x) == "hi" and y == lo(x[1]):
            t = ("carry", x[1])
        elif op == "shld" and src[1:] == ["7"] and x == ("sign", y):
            t = hi(mul(128, y))
        elif op == "shl" and y == 7:
            t = lo(mul(128, x))
        elif op == "shl" and y == 2:
            t = mul(4, x)
        else:
            raise ValueError(f"unmatched round instruction {ins}")
        area[index] = self.decode.get(t, t)

    def batch(self, i, registers, x, y):
        # The 320 instructions themselves are checked by recording.check_steps.
        z, f, g, nz, nf, ng, scratch, dec = registers
        require(self.reg[z] == f"z{i}" and
                self.reg[f] == ("seed", low20(x), -B*2**21) and
                self.reg[g] == ("seed", low20(y), -B*2**42), f"batch {i} inputs")
        for r in (nz, nf, ng, scratch, dec):
            self.reg.pop(r, None)
        self.flag = None
        self.reg[z] = f"z{i+1}"
        u, v, q, r = matrix = tuple(name+str(i) for name in "uvqr")
        for reg, first, second in ((f, u, v), (g, q, r)):
            word = self.reg[reg] = f"packed{i}_{reg}"
            high = ("sar21", add(word, B))
            self.decode[("negativeField", high)] = first
            self.decode[("sar21", add(high, B))] = neg(second)
        return matrix, ("sar20", add(mul(u, x), mul(v, y))), ("sar20", add(mul(q, x), mul(r, y)))


def round_flow(code, batches):
    saved = ["rbp", "r15", "r14", "r13", "r12", "rbx"]
    require(code[:6] == ["push "+r for r in saved] and
            code[-7:] == ["pop "+r for r in reversed(saved)] + ["ret"], "round frame")
    machine = Round()
    i, x, y, matrices = 6, "f0", "g0", []
    for batch, (regs, body) in enumerate(batches):
        start = code.index(body[0], i)
        require(code[start:start+len(body)] == body, "packed block boundary")
        for ins in code[i:start]:
            machine.step(ins)
        m, x, y = machine.batch(batch, regs, x, y)
        matrices.append(m)
        i = start + len(body)
    for ins in code[i:-7]:
        machine.step(ins)
    a, b, c = matrices
    u, v, q, r = (mul(4, t) for t in product(c, product(b, a)))
    require(machine.writes == set(machine.slots) and machine.slots[160] == "z3", "round stores")
    for row, j, k, left, right in (("f", u, v, "f", "g"), ("g", q, r, "f", "g"),
                                   ("d", u, v, "d", "e"), ("e", q, r, "d", "e")):
        for i, expected in enumerate(expected_row(j, k, left, right)):
            require(machine.slots[layout(row, i)] == expected, f"round mismatch at {row}{i}")


def suffix_blocks():
    """Register allocation for the four Suffix.lean blocks, in execution order."""
    # d[4] and f[4] are the signed words at stack offsets 32 and 112.
    first = [
        "mov rsi, [rsp + 32]", "mov rcx, rsi", "sar rcx, 63",
        "mov rax, rcx", "and rax, -19", "add rax, [rsp]",
        "mov rdx, [rsp + 112]", "and ecx, 128", "add rcx, rsi", "sar rdx, 63",
    ]
    for i, dst in enumerate(("rax", "rsi", "rdi", "r8", "rcx")):
        if 1 <= i <= 3:
            first.append(f"mov {dst}, [rsp + {8*i}]")
        first.extend([f"xor {dst}, rdx", f"sub {dst}, rdx"])
    for low, high, dst in (("rax", "rsi", "rdx"), ("rdx", "rdi", "rsi"),
                           ("rsi", "r8", "rdi"), ("rdi", "rcx", "r8")):
        first.extend([f"mov {dst}, {low}", f"sar {dst}, 62",
                      f"add {dst}, {high}", f"and {low}, r12"])
    yield "firstPass", first

    pending = [
        "mov r9, r8", "sar r9, 63", "mov rcx, r9", "and rcx, -19",
        "add rcx, rax", "and r9d, 128", "add r8d, r9d",
        "mov r10, rcx", "sar r10, 62", "add r10, rdx", "and rcx, r12",
        "mov rdx, r10", "sar rdx, 62", "add rdx, rsi",
        "mov r9, rdx", "sar r9, 62", "add r9, rdi",
        "mov rax, r9", "sar rax, 62", "add eax, r8d",
    ]
    yield "pending", pending

    join = ["mov rsi, r10", "shl rsi, 62", "or rsi, rcx"]
    for i, (low, high, dst) in enumerate((("r10", "rdx", "rcx"), ("rdx", "r9", "rdx"),
                                          ("r9", "rax", "r8")), start=1):
        width = 62-2*i
        join.extend([f"shr {low}, {2*i}", f"movabs rdi, {2**width-1}", f"and rdi, {low}"])
        if i < 3:
            join.extend([f"mov {dst}, {high}", f"shl {dst}, {width}"])
        else:
            # Top bit is retained separately in rax until the fold.
            join.extend(["shl rax, 56", f"movabs r8, {127 << 56}", "and r8, rax"])
        join.append(f"or {dst}, rdi")
    yield "joinWords", join

    yield "storeWords", [
        "sar rax, 63", "and eax, 19", "add rax, rsi", "adc rcx, 0", "adc rdx, 0",
        "setb sil", "movzx r10d, sil", "mov rsi, r8", "adc rsi, 0",
        "mov rdi, rax", "add rdi, 19", "mov r9, rcx", "adc r9, 0", "mov r11, rdx",
        "adc r11, 0", "adc r10, r8", "mov r8, r10", "shr r8, 63", "neg r8",
        "and r10, r15", "and r10, r8", "mov r14, r8", "not r14", "and rsi, r14",
        "or rsi, r10", "and r11, r8", "and rdx, r14", "or rdx, r11",
        "and r9, r8", "and rcx, r14", "or rcx, r9", "and r8, rdi", "and r14, rax",
        "or r14, r8", "mov [rbx], r14", "mov [rbx + 8], rcx", "mov [rbx + 16], rdx",
        "mov [rbx + 24], rsi", "mov rax, rbx", "add rsp, 168",
        "pop rbx", "pop r12", "pop r14", "pop r15", "ret",
    ]


def check(asm, batches):
    symbol, = [line[:-1] for line in asm.splitlines() if line.endswith("4fe643inv5round:")]
    code = instructions(asm, symbol, ".Lfunc_end437")
    round_flow(code, batches)
    caller = instructions(asm, "ct_fe64_invert", ".Lfunc_end92")
    # Callee-saved registers hold both masks and the output pointer.
    for r, init in (("r12", f"movabs r12, {R-1}"), ("r15", f"movabs r15, {2**63-1}"),
                    ("rbx", "mov rbx, rdi"), ("r14", "mov r14, rsp")):
        writes = [s for s in caller[:caller.index("call "+symbol)]
                  if s.split()[0] != "push" and base(s.split()[1].rstrip(",")) == r]
        require(writes == [init], f"caller saved {r}")
    index = caller.index("call "+symbol) - 1
    require(caller[index:index+20] == ["mov rdi, r14", "call "+symbol]*10, "caller binding")
    index += 20
    for name, block in suffix_blocks():
        require(caller[index:index+len(block)] == block, f"caller mismatch at {name}")
        index += len(block)
    require(index == len(caller), "extra caller instructions")
    return len(caller), len(code)
