"""Reassemble and run the pinned fe64 functions on Linux x86-64, public inputs only."""
import argparse
import ctypes as ct
from pathlib import Path
import platform
import subprocess
import tempfile

import check
import recording


def extract(asm):
    """Preserve both function bodies and their referenced 40-byte modulus."""
    lines = asm.splitlines()
    name, = [s[:-1] for s in lines if s.endswith("4fe643inv5round:")]

    def function(label):
        start = lines.index(label+":")
        end = lines.index("\t.cfi_endproc", start)
        return "\n".join(lines[start:end+1])

    caller = function("ct_fe64_invert")
    label = next(line.split("rip + ")[1].split("]")[0] for line in caller.splitlines()
                 if "rip + " in line)
    data = lines.index(label+":")
    return "\n".join([
        ".intel_syntax noprefix", ".text", ".globl ct_fe64_invert", caller,
        ".p2align 4", function(name), ".globl check_round", ".set check_round, "+name,
        ".section .rodata", ".p2align 3", *lines[data:data+2],
        '.section .note.GNU-stack,"",@progbits', "",
    ])


def replay(lib, traces):
    words = ct.c_uint64 * 4
    frame = ct.c_int64 * 21
    invert = lib.ct_fe64_invert
    invert.argtypes = [ct.POINTER(ct.c_uint64)] * 2
    invert.restype = ct.c_void_p
    step = lib.check_round
    step.argtypes = [ct.POINTER(ct.c_int64)]
    step.restype = None
    # Independently call the unmodified round with the System V layout
    # d, e, f, g, z. The Rust trace orders these z, f, g, d, e.
    for x, expected in traces.items():
        g = [(x >> (62*j)) % check.RADIX for j in range(5)]
        state = frame(*([0]*5 + [1, 0, 0, 0, 0] + [-19, 0, 0, 0, 128] + g + [-1]))
        for i in range(10):
            step(state)
            row = [state[20], *state[10:20], *state[:10]]
            actual = check.read_row(" ".join(map(str, row)))
            check.require(" ".join(map(str, actual)) == expected[i], f"round {i+1} on {x}")
    print(f"Native round states matched: {len(traces)*10}")

    # Exercise the caller directly, including both settings of bit 255.
    cases = check.caller_cases(traces)
    for x in cases:
        inp = words.from_buffer_copy(x.to_bytes(32, "little"))
        out = words(*([2**64-1]*4))
        check.require(invert(out, inp) == ct.addressof(out), "return pointer")
        check.require(int.from_bytes(bytes(inp), "little") == x, "input changed")
        expected = int(traces[(x % 2**255) % check.P][-1])
        check.require(int.from_bytes(bytes(out), "little") == expected, f"caller on {x}")
    print(f"Native caller outputs matched: {len(cases)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("listing", type=Path)
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64" or ct.sizeof(ct.c_void_p) != 8:
        parser.error("the recording requires the Linux x86-64 System V ABI")
    # Check the raw digest and use only those same bytes. Never reopen a
    # supplied path between validation and assembly.
    asm = extract(recording.pinned_listing(args.listing))
    traces = check.check_rust(check.pinned(check.SOURCE, check.RUST_DIGEST))
    with tempfile.TemporaryDirectory() as tmp:
        library = Path(tmp) / "replay.so"
        subprocess.run(["gcc", "-nostdlib", "-shared", "-Wl,-z,defs", "-x", "assembler",
                        "-o", str(library), "-"], input=asm, text=True, check=True)
        replay(ct.CDLL(str(library)), traces)


if __name__ == "__main__":
    main()
