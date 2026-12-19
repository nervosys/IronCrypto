"""Check the fe64 integer proof, its external inputs and Rust round traces."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile

import compose_spec
import mapping
import recording

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parents[1] / "crates/ic-ec/src/fe64/inv.rs"
P = 2**255 - 19
RADIX = 2**62
RUST_DIGEST = "055891dc5f61ca97c9c1ef41108c2766f05ff4385c2f4217d2bdc5df43adcd79"


def require(value, message):
    if not value:
        raise ValueError(message)


def pinned(path, digest):
    """Pin the reviewed interface. A hash alone proves no arithmetic."""
    text = path.read_text(encoding="utf-8")
    require(hashlib.sha256(text.encode()).hexdigest() == digest,
            f"{path} changed. Review the mapping before reusing this proof.")
    return text


def check_targets(root):
    # IronProof 6d4ccc2. Check the two JSON targets and the exact-integer
    # enclosure program, including the generator it imports, before use.
    targets = root / "ontology/targets"
    round_spec = pinned(targets / "ironcrypto.ic-ec.fe64.inv.round.json",
                        "3d9beb058a41f2b06885a7c6e17120d6b1ec7e2d45d7eaa0e44156f44d46df8e")
    caller = pinned(targets / "ironcrypto.ic-ec.fe64.inv.invert.json",
                    "ac9f1f6ecf4a113d7435dca6e5c605ee2b26087a32df1d0bc18389777473212a")
    mapping.check(json.loads(round_spec), (HERE / "Inverse.lean").read_text(encoding="utf-8"))
    mapping.caller(json.loads(caller))
    print("IronProof targets matched the packed equations, matrix, row updates and caller")
    # The composition proofs' statements, generated afresh from the round,
    # normalize and normalize_range targets and compared byte for byte.
    compose_spec.check_targets(root, HERE)
    print("RoundSpec.lean and NormalizeSpec.lean matched the round, normalize and normalize_range targets")


def check_bound(root):
    program = root / "scripts/check_fe64_divstep_bound.py"
    pinned(program, "054fdc210b94a6ccc17b601da06f930c23d08b9564b31a089c6c1b864ff60072")
    pinned(program.with_name("gen_fe64_divsteps_target.py"),
           "137d91fa966f4819dc60c944c012b7e606d1857c8ed6b841c6a3f0e6aadd1e20")
    cmd = [sys.executable, "-B", str(program)]
    subprocess.run(cmd + ["--self-test"], check=True)
    subprocess.run(cmd + ["--steps", "588"], check=True)


def check_lean(lean, mathlib, traces):
    env = os.environ.copy()
    if mathlib:
        lake = mathlib.resolve() / ".lake"
        paths = [lake / "build/lib/lean", *sorted(lake.glob("packages/*/.lake/build/lib/lean"))]
        env["LEAN_PATH"] = os.pathsep.join(map(str, paths))
    expected = {
        "SignedUnit": (
            "'Fe64.signed_unit' depends on axioms: [propext, Classical.choice, Quot.sound]\n"
            "'Fe64.signed_tail' depends on axioms: [propext, Classical.choice, Quot.sound]"
        ),
        "Bound": "'Fe64.inverse' depends on axioms: [propext, Classical.choice, Quot.sound]",
        "Entry": "'Fe64.recorded' depends on axioms: [propext, Classical.choice, Quot.sound]",
        "Compute": "'Fe64.machine_spec' depends on axioms: [propext, Classical.choice, Quot.sound]",
        "Run": "'Fe64.run_spec' depends on axioms: [propext, Classical.choice, Quot.sound]",
        "Suffix": "'Fe64.callerOutput' depends on axioms: [propext, Classical.choice, Quot.sound]",
        "Listing": "'Fe64.listing_spec' depends on axioms: [propext, Classical.choice, Quot.sound]",
        "RoundPre": "'Fe64.round_stage_preconditions' depends on axioms: [propext, Classical.choice, Quot.sound]",
        "RoundCompose": (
            "'Fe64.round_stage_obligations' depends on axioms: [propext, Classical.choice, Quot.sound]\n"
            "'Fe64.round_composition' depends on axioms: [propext, Classical.choice, Quot.sound]"
        ),
        "NormalizeCompose": (
            "'Fe64.normalize_composition' does not depend on any axioms\n"
            "'Fe64.normalize_range_composition' depends on axioms: [propext, Classical.choice, Quot.sound]"
        ),
    }
    for path in sorted(HERE.glob("*.lean")):
        compose_spec.check_forbidden(path)
    if Path(lean).is_file():
        lean = str(Path(lean).resolve())
    # Compile from source in dependency order, never consume stale project objects.
    with tempfile.TemporaryDirectory() as out:
        env["LEAN_PATH"] = os.pathsep.join(filter(None, [out, env.get("LEAN_PATH")]))
        modules = ("SignedUnit", "Inverse", "Polygon", "Bound", "Entry", "Packed", "Product",
                   "Compute", "Select", "Carry", "Pairs", "Output", "Run", "Suffix", "Listing",
                   # IronProof's integer composition obligations, in Lean core alone.
                   "ComposeLib", "RoundSpec", "RoundPre", "RoundMatrix", "RoundFg", "RoundDe",
                   "RoundCompose", "NormalizeSpec", "NormalizeCompose")
        for module in modules:
            result = subprocess.run([lean, "-o", str(Path(out) / (module + ".olean")),
                                     module + ".lean"], cwd=HERE, env=env,
                                    stdout=subprocess.PIPE, encoding="utf-8")
            print(result.stdout, end="")
            result.check_returncode()
            require(result.stdout.strip() == expected.get(module, ""),
                    f"review {module} diagnostics and axioms")

        # The private Rust routine expects canonical inputs. Also test the
        # caller's reduction for every noncanonical 255-bit value and bit 255.
        cases = caller_cases(traces)
        result = subprocess.run([lean, "--run", "Compare.lean"], cwd=HERE, env=env,
                                input="".join(f"{x}\n" for x in cases), encoding="utf-8",
                                stdout=subprocess.PIPE, check=True)
        check_states(traces, cases, result.stdout.splitlines())


def caller_cases(traces):
    values = [*traces, *range(P, 2**255)]
    return [x + bit for bit in (0, 2**255) for x in values]


def check_states(traces, cases, output):
    require(len(output) == 11*len(cases), "wrong number of Lean trace rows")
    for i, x in enumerate(cases):
        expected = traces[(x % 2**255) % P]
        for j, row in enumerate(expected):
            require(output[11*i+j] == row, f"Lean/Rust mismatch for x={x}, row {j+1}")
    print(f"{len(cases)} Lean executions matched all ten Rust states and the final word value")


def fixtures():
    # Each radix boundary, both sides of every 20-bit cut, and dense words.
    values = {*range(19), P-1, P-2, P//2}
    for bit in {*range(0, 255, 20), 62, 64, 124, 128, 186, 192, 248, 254}:
        for delta in (-1, 0, 1):
            v = (1 << bit) + delta
            values.update((v, (-v) % P))
    rng = random.Random(0)  # reproducible public inputs
    values.update(rng.randrange(P) for _ in range(256))
    return sorted(values)


def read_row(line):
    words = list(map(int, line.split()))
    require(len(words) == 21, "wrong state width")
    rows = []
    for i in range(1, 21, 5):
        limbs = words[i:i+5]
        require(all(0 <= v < RADIX for v in limbs[:4]), "noncanonical low limb")
        rows.append(sum(v << (62*j) for j, v in enumerate(limbs)))
    return (words[0], *rows)


def compare(x, lines):
    trace = []
    z, f, g = -1, P, x
    for i in range(10):
        for _ in range(60):
            if g % 2 == 0:
                z, g = z-1, g//2
            elif z < 0:
                z, f, g = -2-z, g, (g-f)//2
            else:
                z, g = z-1, (g+f)//2
        actual = read_row(next(lines))
        trace.append(" ".join(map(str, actual)))
        where = f"x={x}, round {i+1}"
        require(actual[:3] == (z, f, g), f"full-width recurrence at {where}")
        d, e = actual[3:]
        require(-2*P < d < P and -2*P < e < P, f"coefficient bounds at {where}")
        require((d*x-f) % P == (e*x-g) % P == 0, f"coefficient invariant at {where}")
        require(x or d % P == 0, f"zero coefficient at {where}")
    require(g == 0 and abs(f) == (1 if x else P), f"termination for {x}")
    words = list(map(int, next(lines).split()))
    out = sum(v << (64*j) for j, v in enumerate(words))
    require(len(words) == 4 and out == (pow(x, -1, P) if x else 0),
            f"canonical inverse for {x}")
    return f < 0, [*trace, str(out)]


def check_rust(source):
    # Use a private copy to avoid exposing round state in any library build.
    call = "round(&mut st);"
    require(source.count(call) == 10, "expected ten calls in invert")
    instrumented = source.replace(call, call + " emit(&st);")
    helper = (HERE / "trace.rs").read_text(encoding="utf-8")
    inputs = fixtures()
    data = "".join(" ".join(str(x >> i & (2**64-1)) for i in range(0, 256, 64)) + "\n"
                   for x in inputs)
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "trace.rs"
        exe = src.with_suffix(".exe" if os.name == "nt" else "")
        src.write_text("mod inv {\n" + instrumented + "\n" + helper +
                       "\n}\nfn main() { inv::trace(); }\n", encoding="utf-8")
        subprocess.run(["rustc", "--edition=2024", "-O", str(src), "-o", str(exe)], check=True)
        output = subprocess.run([str(exe)], input=data, text=True, stdout=subprocess.PIPE, check=True)
    lines = iter(output.stdout.splitlines())
    traces, signs = {}, set()
    for x in inputs:
        sign, traces[x] = compare(x, lines)
        signs.add(sign)
    require(signs == {True, False} and next(lines, None) is None, "trace coverage")
    print(f"{len(inputs)} Rust inversions, ten rounds each, both final signs and zero passed")
    return traces


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ironproof", type=Path, help="also cross-check IronProof targets and the 588-step bound")
    parser.add_argument("--recording", type=Path, help="also audit the v0.11.0 evidence directory")
    parser.add_argument("--listing", type=Path, help="check the pinned listing without solver logs")
    parser.add_argument("--mathlib", type=Path, help="built mathlib checkout (otherwise LEAN_PATH)")
    parser.add_argument("--lean", default="lean")
    parser.add_argument("--rust-only", action="store_true", help="only run differential tests")
    args = parser.parse_args()
    if args.rust_only and (args.ironproof or args.recording or args.listing):
        parser.error("--rust-only cannot be combined with external checks")
    if args.recording and args.listing:
        parser.error("--recording already checks the listing")
    if args.recording and not args.ironproof:
        parser.error("--recording requires --ironproof")
    source = pinned(SOURCE, RUST_DIGEST)
    traces = check_rust(source)
    if not args.rust_only:
        check_lean(args.lean, args.mathlib, traces)
        if args.listing:
            recording.pinned_listing(args.listing)
        if args.ironproof:
            check_targets(args.ironproof)
            check_bound(args.ironproof)
        if args.recording:
            recording.audit(args.recording, args.ironproof)


if __name__ == "__main__":
    main()
