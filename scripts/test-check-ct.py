#!/usr/bin/env python3
"""Tests for fail-closed assembly inspection; no Rust builds required."""
import importlib.util
from pathlib import Path
import collections
import re
import unittest
from unittest import mock
import subprocess
import tempfile

spec = importlib.util.spec_from_file_location("check_ct", Path(__file__).with_name("check-ct.py"))
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


def assembly(instruction="ret"):
    return "\n".join(f"{name}:\n\t{instruction}\n\t.size {name}, .-{name}"
                     for name in audit.SYMBOLS)


def emitted(command, kind):
    """The path `command` asks rustc to write `kind` to, or None."""
    return next((Path(a.removeprefix(f"--emit={kind}=")) for a in command
                 if a.startswith(f"--emit={kind}=")), None)


def fake_toolchain(text, outputs=None, obj=True, bitcode=True, printed=True):
    """A stand-in for cargo and the llc that build_probe runs (llc_tool
    patched to "llc"): cargo writes the assembly, object and bitcode it is
    asked for, `obj` and `bitcode` saying whether it manages the last two,
    and llc prints `text` from the bitcode, which must exist. Each assembly
    path written is appended to `outputs`, and none may exist beforehand."""
    def run(command, **_):
        if command[0] == "llc":
            source = Path(command[command.index("-o") - 1])
            if not source.is_file():
                raise AssertionError("llc ran on bitcode that was not written")
            out = Path(command[command.index("-o") + 1])
        else:
            out = emitted(command, "asm")
            if obj and emitted(command, "obj"):
                emitted(command, "obj").write_bytes(b"")
            if bitcode and emitted(command, "llvm-bc"):
                emitted(command, "llvm-bc").write_bytes(b"")
        if out is not None:
            if out.exists():
                raise AssertionError(f"{out} existed before it was written")
            if outputs is not None:
                outputs.append(out)
            if printed:
                out.write_text(text, encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, stdout="")
    return run


def no_llc():
    return mock.patch.object(audit, "llc_tool", return_value="llc")


class InspectionTests(unittest.TestCase):
    def test_all_probes_are_required(self):
        with self.assertRaisesRegex(ValueError, "missing probe"):
            audit.inspect(assembly().replace("ct_reduce_q:", "unrelated:"), audit.TARGETS[0])

    def test_target_probes_are_required_on_their_target_only(self):
        common = "\n".join(f"{name}:\n\tret\n\t.size {name}, .-{name}"
                           for name in audit.symbols_for("thumbv7em-none-eabihf"))
        with self.assertRaisesRegex(ValueError, "missing probe"):
            audit.inspect(common, "x86_64-unknown-linux-gnu")
        self.assertEqual(audit.inspect(common, "thumbv7em-none-eabihf"), [])

    def test_unterminated_and_duplicate_bodies_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "unterminated"):
            audit.bodies("ct_reduce_q:\n\tret")
        with self.assertRaisesRegex(ValueError, "unterminated"):
            audit.bodies(assembly().replace("\t.size ct_reduce_q, .-ct_reduce_q", ""))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            audit.bodies(assembly() + "\nct_reduce_q:")

    def test_empty_bodies_are_rejected(self):
        self.assertTrue(audit.inspect(assembly(""), audit.TARGETS[0]))
        self.assertTrue(audit.inspect(assembly("# no instructions"), audit.TARGETS[0]))

    def test_branches_divisions_and_calls_are_rejected(self):
        cases = {
            "x86_64-unknown-linux-gnu": ("jne .L1", "je .L1", "loop .L1", "idivq %rcx", "divl %ecx", "callq helper", "jmp helper"),
            "thumbv6m-none-eabi": ("bgt .L1", "blo .L1", "beq.w .L1", "cbnz r0, .L1", "bl __aeabi_uidiv", "blx r3", "bx r3", "udiv r0, r1, r2", "tbb [pc, r0]"),
            "riscv32imac-unknown-none-elf": ("bne a0, a1, .L1", "bleu a0, a1, .L1", "beqz a0, .L1", "c.bnez a0, .L1", "c.j .L1", "divu a0, a1, a2", "rem a0, a1, a2", "call __udivsi3", "tail helper", "jalr a0"),
            "aarch64-unknown-linux-gnu": ("b.ne .L1", "b.eq .L1", "b.hs .L1", "cbz x0, .L1", "cbnz w3, .L1", "tbz x0, #3, .L1", "tbnz w1, #0, .L1", "b .L1", "bl memcpy", "blr x8", "br x16", "braaz x1", "retaa", "ret x1", "udiv x0, x1, x2", "sdiv w0, w1, w2"),
        }
        for target, instructions in cases.items():
            for instruction in instructions:
                with self.subTest(target=target, instruction=instruction):
                    self.assertEqual(len(audit.inspect(assembly(instruction), target)),
                                     len(audit.symbols_for(target)))

    def test_returns_directives_and_comments_are_not_branches(self):
        cases = {
            "x86_64-unknown-linux-gnu": ("retq", "cmovneq %rax, %rcx", ".long 40318", "# idivq %rax"),
            "thumbv7em-none-eabihf": ("bx lr", "pop {r7, pc}", "asrs r0, r0, #31", "it ne", "@ bl helper"),
            "riscv32imac-unknown-none-elf": ("ret", "srai a0, a0, 31", "# call helper"),
            "aarch64-unknown-linux-gnu": ("ret", "csel x0, x1, x2, ne", "bic x0, x1, x2", "bfi x0, x1, #3, #4", "aese v0.16b, v1.16b", "// bl helper"),
        }
        for target, instructions in cases.items():
            for instruction in instructions:
                with self.subTest(target=target, instruction=instruction):
                    self.assertFalse(audit.forbidden(instruction, target))

    def test_vector_sign_mask_moves_are_rejected_on_x86_64(self):
        moves = ("movmskps %xmm1, %eax", "movmskpd %xmm0, %ecx", "pmovmskb %xmm2, %edx",
                 "vpmovmskb %ymm0, %eax", "vmovmskps %ymm3, %eax", "vmovmskpd %xmm4, %r8d",
                 "movmskps eax, xmm1", "pmovmskb edx, xmm2")
        for target in ("x86_64-unknown-linux-gnu", "x86_64-linux-android"):
            for instruction in moves:
                with self.subTest(target=target, instruction=instruction):
                    self.assertTrue(audit.mask_move(instruction, target))
                    found = audit.inspect(assembly(instruction), target)
                    self.assertEqual(len(found), len(audit.symbols_for(target)))
                    self.assertTrue(all("sign-mask move" in f for f in found))
        # The integer compare and moves around one, and a comment, are not it.
        for instruction in ("pcmpeqd %xmm0, %xmm1", "por %xmm0, %xmm1", "movq %xmm0, %rax",
                            "pshufd $238, %xmm1, %xmm3", "# movmskps %xmm1, %eax"):
            with self.subTest(instruction=instruction):
                self.assertFalse(audit.mask_move(instruction, "x86_64-unknown-linux-gnu"))
                self.assertEqual(audit.inspect(assembly(instruction + "\n\tretq"),
                                               "x86_64-unknown-linux-gnu"), [])
        self.assertFalse(audit.mask_move("movmskps %xmm1, %eax", "aarch64-unknown-linux-gnu"))


class CallTests(unittest.TestCase):
    """Calls into bodies in the same file are followed, not trusted."""

    X86 = "x86_64-unknown-linux-gnu"

    def with_helper(self, helper_instruction, call="callq\thelper"):
        helper = (f"\t.type helper,@function\nhelper:\n\t{helper_instruction}\n"
                  "\t.size helper, .-helper")
        return assembly(call) + "\n" + helper

    def test_a_clean_helper_passes(self):
        self.assertEqual(audit.inspect(self.with_helper("retq"), self.X86), [])

    def test_a_branch_in_a_helper_is_reported_against_the_probe(self):
        found = audit.inspect(self.with_helper("jne .L1"), self.X86)
        self.assertEqual(len(found), len(audit.symbols_for(self.X86)))
        self.assertTrue(all(" -> helper: jne .L1" in f for f in found), found)

    def test_tail_calls_and_other_targets_are_followed(self):
        self.assertTrue(audit.inspect(self.with_helper("jne .L1", "jmp\thelper"), self.X86))
        a64 = "aarch64-unknown-linux-gnu"
        self.assertTrue(audit.inspect(self.with_helper("b.ne .L1", "b\thelper"), a64))
        self.assertTrue(audit.inspect(self.with_helper("cbz x0, .L1", "bl\thelper"), a64))
        self.assertEqual(audit.inspect(self.with_helper("ret", "b\thelper"), a64), [])
        self.assertTrue(audit.inspect(
            self.with_helper("bne .L1", "bl\thelper"), "thumbv7em-none-eabihf"))
        self.assertTrue(audit.inspect(
            self.with_helper("bnez a0, .L1", "call\thelper"), "riscv32imac-unknown-none-elf"))

    def test_a_helper_that_calls_itself_ends(self):
        asm = self.with_helper("callq\thelper")
        self.assertEqual(audit.inspect(asm, self.X86), [])

    def test_a_call_to_an_undefined_symbol_stays_forbidden(self):
        found = audit.inspect(self.with_helper("callq\t__multi3"), self.X86)
        self.assertEqual(len(found), len(audit.symbols_for(self.X86)))



class TargetSymbolTests(unittest.TestCase):
    """The x86-64-only probes are required there and nowhere else."""

    def test_x86_only_probes_are_required_on_x86(self):
        asm = assembly().replace(f"{audit.X86_ONLY[0]}:", "unrelated:")
        with self.assertRaisesRegex(ValueError, "missing probe"):
            audit.inspect(asm, "x86_64-unknown-linux-gnu")

    def test_and_not_elsewhere(self):
        asm = "\n".join(f"{name}:\n\tbx lr\n\t.size {name}, .-{name}"
                        for name in audit.symbols_for("thumbv7em-none-eabihf"))
        self.assertEqual(audit.inspect(asm, "thumbv7em-none-eabihf"), [])
        self.assertTrue(set(audit.X86_ONLY) <= set(audit.symbols_for("x86_64-unknown-linux-gnu")))
        self.assertFalse(set(audit.X86_ONLY) & set(audit.symbols_for("riscv32imac-unknown-none-elf")))


class Ed448SymbolTests(unittest.TestCase):
    """Ed448's probes are required on the 64-bit targets and not on the
    32-bit ones."""

    def test_required_on_64_bit_targets_only(self):
        for target in audit.TARGETS:
            with self.subTest(target):
                wide = target.startswith(("x86_64", "aarch64"))
                self.assertEqual(set(audit.ED448) <= set(audit.symbols_for(target)), wide)
                self.assertFalse(not wide and set(audit.ED448) & set(audit.symbols_for(target)))
        asm = assembly().replace(f"{audit.ED448[0]}:", "unrelated:")
        with self.assertRaisesRegex(ValueError, "missing probe"):
            audit.inspect(asm, "aarch64-unknown-linux-gnu")
        self.assertEqual(audit.inspect(asm, "riscv32imac-unknown-none-elf"), [])


class P521FieldSymbolTests(unittest.TestCase):
    """P-521's 58-bit field probes, like Ed448's, are required on the
    64-bit targets and not on the 32-bit ones."""

    def test_required_on_64_bit_targets_only(self):
        for target in audit.TARGETS:
            with self.subTest(target):
                wide = target.startswith(("x86_64", "aarch64"))
                self.assertEqual(set(audit.P521_58) <= set(audit.symbols_for(target)), wide)
                self.assertFalse(not wide and set(audit.P521_58) & set(audit.symbols_for(target)))
        asm = assembly().replace(f"{audit.P521_58[0]}:", "unrelated:")
        with self.assertRaisesRegex(ValueError, "missing probe"):
            audit.inspect(asm, "x86_64-unknown-linux-gnu")
        self.assertEqual(audit.inspect(asm, "thumbv7em-none-eabihf"), [])


class Nist64SymbolTests(unittest.TestCase):
    """The generic P-256 additions and the P-256 and P-384 divsteps
    inversions are required on every 64-bit target, x86-64 and aarch64
    alike, and on no 32-bit one."""

    def test_required_on_64_bit_targets_only(self):
        for target in audit.TARGETS:
            with self.subTest(target):
                wide = target.startswith(("x86_64", "aarch64"))
                self.assertEqual(set(audit.NIST_64) <= set(audit.symbols_for(target)), wide)
                self.assertFalse(not wide and set(audit.NIST_64) & set(audit.symbols_for(target)))
        self.assertFalse(set(audit.NIST_64) & (set(audit.X86_ONLY) | set(audit.AARCH64_ONLY)))
        for name in audit.NIST_64:
            asm = assembly().replace(f"{name}:", "unrelated:")
            with self.subTest(name), self.assertRaisesRegex(ValueError, "missing probe"):
                audit.inspect(asm, "aarch64-unknown-linux-gnu")
        self.assertEqual(audit.inspect(asm, "thumbv7em-none-eabihf"), [])


class Fe51SymbolTests(unittest.TestCase):
    """The portable radix-2^51 field's addition is required on every 64-bit
    target and on no 32-bit one."""

    def test_required_on_64_bit_targets_only(self):
        for target in audit.TARGETS:
            with self.subTest(target):
                wide = target.startswith(("x86_64", "aarch64"))
                self.assertEqual(set(audit.FE51) <= set(audit.symbols_for(target)), wide)
                self.assertFalse(not wide and set(audit.FE51) & set(audit.symbols_for(target)))
        self.assertFalse(set(audit.FE51) & (set(audit.X86_ONLY) | set(audit.AARCH64_ONLY)))
        asm = assembly().replace("ct_fe51_add:", "unrelated:")
        with self.assertRaisesRegex(ValueError, "missing probe"):
            audit.inspect(asm, "aarch64-unknown-linux-gnu")
        self.assertEqual(audit.inspect(asm, "riscv32imac-unknown-none-elf"), [])


class P256FieldSymbolTests(unittest.TestCase):
    """P-256's portable field operations are required on every 64-bit target
    and on no 32-bit one, each on its own."""

    def test_required_on_64_bit_targets_only(self):
        for target in audit.TARGETS:
            with self.subTest(target):
                wide = target.startswith(("x86_64", "aarch64"))
                self.assertEqual(set(audit.P256_FIELD) <= set(audit.symbols_for(target)), wide)
                self.assertFalse(not wide and set(audit.P256_FIELD) & set(audit.symbols_for(target)))
        self.assertFalse(set(audit.P256_FIELD) & (set(audit.X86_ONLY) | set(audit.AARCH64_ONLY)))
        self.assertEqual(len(audit.P256_FIELD), 4)
        for name in audit.P256_FIELD:
            asm = assembly().replace(f"{name}:", "unrelated:")
            with self.subTest(name), self.assertRaisesRegex(ValueError, "missing probe"):
                audit.inspect(asm, "x86_64-unknown-linux-gnu")
            self.assertEqual(audit.inspect(asm, "riscv32imac-unknown-none-elf"), [])


class P384FieldSymbolTests(unittest.TestCase):
    """P-384's portable field operations are required where P-256's are, on
    every 64-bit target and on no 32-bit one, each on its own."""

    def test_required_on_64_bit_targets_only(self):
        for target in audit.TARGETS:
            with self.subTest(target):
                wide = target.startswith(("x86_64", "aarch64"))
                self.assertEqual(set(audit.P384_FIELD) <= set(audit.symbols_for(target)), wide)
                self.assertFalse(not wide and set(audit.P384_FIELD) & set(audit.symbols_for(target)))
                self.assertEqual(set(audit.P384_FIELD) <= set(audit.symbols_for(target)),
                                 set(audit.P256_FIELD) <= set(audit.symbols_for(target)))
        self.assertFalse(set(audit.P384_FIELD) & (set(audit.X86_ONLY) | set(audit.AARCH64_ONLY)))
        self.assertEqual(len(audit.P384_FIELD), 4)
        for name in audit.P384_FIELD:
            asm = assembly().replace(f"{name}:", "unrelated:")
            with self.subTest(name), self.assertRaisesRegex(ValueError, "missing probe"):
                audit.inspect(asm, "x86_64-unknown-linux-gnu")
            self.assertEqual(audit.inspect(asm, "riscv32imac-unknown-none-elf"), [])


class PqEncode64SymbolTests(unittest.TestCase):
    """The 64-bit portable ML-KEM/ML-DSA encoding probes are required on every
    64-bit target and on no 32-bit one, each on its own."""

    def test_required_on_64_bit_targets_only(self):
        for target in audit.TARGETS:
            with self.subTest(target):
                wide = target.startswith(("x86_64", "aarch64"))
                self.assertEqual(set(audit.PQ_ENCODE_64) <= set(audit.symbols_for(target)), wide)
                self.assertFalse(not wide and set(audit.PQ_ENCODE_64) & set(audit.symbols_for(target)))
        self.assertFalse(set(audit.PQ_ENCODE_64) & (set(audit.X86_ONLY) | set(audit.AARCH64_ONLY)))
        self.assertEqual(len(audit.PQ_ENCODE_64), 9)
        for name in audit.PQ_ENCODE_64:
            asm = assembly().replace(f"{name}:", "unrelated:")
            with self.subTest(name), self.assertRaisesRegex(ValueError, "missing probe"):
                audit.inspect(asm, "aarch64-unknown-linux-gnu")
            self.assertEqual(audit.inspect(asm, "riscv32imac-unknown-none-elf"), [])


class CpuDispatchTests(unittest.TestCase):
    """The cpu-feature dispatch rule: a conditional branch in a body that
    takes no input is excused, in the probes listed under it, and nothing
    that reads an input is."""

    X86 = "x86_64-unknown-linux-gnu"
    PROBE = "ct_vregs_wipe"
    CACHE = "_RNvNtCs1_7ic_core9x86_state6CACHED.0(%rip)"

    def run_on(self, lines, probe=PROBE):
        return X86LoopTests.run_on(self, lines, probe)

    def shape(self, first=None):
        return [first or f"movzbl {self.CACHE}, %r8d", "testb $1, %r8b", "je .LBB0_1",
                "xorl %ecx, %ecx", "xorl %eax, %eax", "movq %rbx, %rsi", "cpuid",
                "xchgq %rbx, %rsi", "testl %eax, %eax", "je .LBB0_1",
                f"movb %r8b, {self.CACHE}", ".LBB0_1:", "vzeroall", "retq"]

    def test_branches_on_the_cache_and_cpuid_are_excused(self):
        failures, excused = self.run_on(self.shape())
        self.assertEqual(failures, [])
        self.assertEqual(excused, collections.Counter({(self.PROBE, "cpu-feature dispatch"): 2}))

    def test_a_branch_on_an_argument_is_not(self):
        for first in ("movzbl (%rdi), %r8d", "movl %edi, %r8d", "movzbl 8(%rsp), %r8d",
                      "movzbl other(%rip), %r8d", "movq %xmm0, %r8"):
            with self.subTest(first):
                failures, excused = self.run_on(self.shape(first))
                self.assertIn(f"{self.PROBE}: je .LBB0_1", failures)
                self.assertFalse(excused)

    def test_an_argument_read_on_one_path_only_is_not(self):
        # rcx is written on the fall-through path only, and read after the join.
        lines = [f"movzbl {self.CACHE}, %r8d", "testb $1, %r8b", "je .LBB0_1",
                 "xorl %ecx, %ecx", ".LBB0_1:", "testl %ecx, %ecx", "jne .LBB0_2",
                 ".LBB0_2:", "retq"]
        failures, excused = self.run_on(lines)
        self.assertEqual(len(failures), 2)
        self.assertFalse(excused)

    def test_a_byte_write_does_not_hide_the_rest_of_an_argument(self):
        lines = ["movb $1, %dl", "testq %rdx, %rdx", "je .LBB0_1", ".LBB0_1:", "retq"]
        failures, excused = self.run_on(lines)
        self.assertEqual(failures, [f"{self.PROBE}: je .LBB0_1"])
        lines[0] = "movl $1, %edx"
        failures, excused = self.run_on(lines)
        self.assertEqual(failures, [])

    def test_a_call_or_a_jump_out_is_not(self):
        for extra in ("callq helper", "pushq %rbx"):
            with self.subTest(extra):
                failures, _ = self.run_on([extra] + self.shape())
                self.assertIn(f"{self.PROBE}: je .LBB0_1", failures)
        failures, excused = self.run_on([f"movzbl {self.CACHE}, %r8d", "testb $1, %r8b",
                                         "je elsewhere", "retq"])
        self.assertEqual(failures, [f"{self.PROBE}: je elsewhere"])

    def run_with_helper(self, lines, helper):
        """`run_on` with a function `helper` defined in the file."""
        body = "".join(line + "\n" if line.endswith(":") else f"\t{line}\n" for line in lines)
        extra = "".join(f"\t{line}\n" for line in helper)
        asm = (assembly("retq").replace(f"{self.PROBE}:\n\tretq\n", f"{self.PROBE}:\n{body}")
               + f"\n\t.type\thelper,@function\nhelper:\n{extra}\t.size helper, .-helper\n")
        excused = collections.Counter()
        failures = audit.inspect(asm, self.X86, excused)
        return failures + audit.over_ceiling(self.X86, excused), excused

    def framed(self, call="callq helper"):
        """The shape with the alignment push and pops and a call, as the
        clear compiles where the AVX-512 part is a function of its own."""
        lines = ["pushq %rax"] + self.shape()
        lines.insert(lines.index(".LBB0_1:") + 1, call)
        lines.insert(lines.index("retq"), "popq %rax")
        return lines

    def test_a_call_into_a_body_that_takes_no_input_is_followed(self):
        helper = FullClearTests.WIDE + ["retq"]
        failures, excused = self.run_with_helper(self.framed(), helper)
        self.assertEqual(failures, [])
        self.assertEqual(excused, collections.Counter({(self.PROBE, "cpu-feature dispatch"): 2}))

    def test_a_call_into_a_body_that_reads_an_input_is_not(self):
        for first in ("movq (%rdi), %rax", "movl %esi, %eax", "vmovdqa %xmm1, %xmm9",
                      "callq elsewhere"):
            with self.subTest(first):
                failures, excused = self.run_with_helper(self.framed(), [first, "retq"])
                self.assertIn(f"{self.PROBE}: je .LBB0_1", failures)
                self.assertFalse(excused)

    def test_a_call_that_cannot_be_read_is_not(self):
        for call in ("callq elsewhere", "callq *%rax", "callq *helper(%rip)"):
            with self.subTest(call):
                failures, _ = self.run_with_helper(self.framed(call), ["retq"])
                self.assertIn(f"{self.PROBE}: je .LBB0_1", failures)
        # A body that calls itself is not taken to be input-free.
        failures, _ = self.run_with_helper(self.framed(), ["callq helper", "retq"])
        self.assertIn(f"{self.PROBE}: je .LBB0_1", failures)

    def test_only_the_alignment_push_and_pop(self):
        helper = ["retq"]
        moved = self.framed()
        moved.insert(1, moved.pop(0))
        broken = {
            "push not first": moved,
            "push of another register": ["pushq %rbx"] + self.framed()[1:],
            "push of an argument": ["pushq %rdi"] + self.framed()[1:],
            "pop into a callee-saved register": [
                "popq %rbx" if line == "popq %rax" else line for line in self.framed()],
            "pop not before the return": [
                line for line in self.framed() if line != "popq %rax"][:-1]
                + ["popq %rax", "nop", "retq"],
        }
        failures, _ = self.run_with_helper(self.framed(), helper)
        self.assertEqual(failures, [])
        for name, lines in broken.items():
            with self.subTest(name):
                failures, _ = self.run_with_helper(lines, helper)
                self.assertIn(f"{self.PROBE}: je .LBB0_1", failures)

    def test_more_than_the_ceiling_fails(self):
        ceiling = audit.X86_EXCUSE_CEILINGS[self.PROBE]["cpu-feature dispatch"]
        lines = [f"movzbl {self.CACHE}, %r8d"]
        for k in range(ceiling + 1):
            lines += ["testb $1, %r8b", f"je .LBB0_{k}", f".LBB0_{k}:"]
        failures, _ = self.run_on(lines + ["retq"])
        self.assertEqual(len(failures), 1)
        self.assertIn("more than the", failures[0])

    def test_a_probe_not_listed_excuses_nothing(self):
        failures, excused = self.run_on(self.shape(), "ct_reduce_q")
        self.assertEqual(failures, ["ct_reduce_q: je .LBB0_1"] * 2)
        self.assertFalse(excused)
        self.assertNotIn("ct_reduce_q", audit.X86_EXCUSE_CEILINGS)


class FullClearTests(unittest.TestCase):
    """X86_WIPED_ALL: every path to a return zeroes xmm0-15, and a path that
    names an AVX-512 register zeroes zmm0-31 and k1-k7 too."""

    X86 = "x86_64-unknown-linux-gnu"
    PROBE = "ct_vregs_wipe"
    WIDE = ([f"vpxord %zmm{n}, %zmm{n}, %zmm{n}" for n in range(16, 32)]
            + [f"kxorw %k{n}, %k{n}, %k{n}" for n in range(1, 8)])
    SSE = [f"xorps %xmm{n}, %xmm{n}" for n in range(16)]

    def clear(self, lines):
        body = "".join(line + "\n" if line.endswith(":") else f"\t{line}\n" for line in lines)
        asm = assembly("retq").replace(f"{self.PROBE}:\n\tretq\n", f"{self.PROBE}:\n{body}")
        return audit.full_clear_failures(asm, self.X86)

    def paths(self, wide=None, sse=None, zeroall="vzeroall"):
        return (["testb $8, %r8b", "je .LBB0_1"] + (wide or self.WIDE) + [".LBB0_1:",
                "testb $2, %r8b", "je .LBB0_2", zeroall, "retq", ".LBB0_2:"]
                + (sse or self.SSE) + ["retq"])

    def test_the_real_shape_passes(self):
        self.assertEqual(self.clear(self.paths()), [])

    def test_a_register_left_out_of_any_clear_fails(self):
        for n in range(16, 32):
            with self.subTest(f"zmm{n}"):
                wide = [l for l in self.WIDE if f"%zmm{n}," not in l]
                self.assertTrue(self.clear(self.paths(wide=wide)))
        for n in range(1, 8):
            with self.subTest(f"k{n}"):
                wide = [l for l in self.WIDE if f"%k{n}," not in l]
                self.assertTrue(self.clear(self.paths(wide=wide)))
        for n in range(16):
            with self.subTest(f"xmm{n}"):
                sse = [l for l in self.SSE if f"%xmm{n}," not in l]
                self.assertTrue(self.clear(self.paths(sse=sse)))
        self.assertTrue(self.clear(self.paths(zeroall="vzeroupper")))

    def test_a_write_after_the_clear_fails(self):
        lines = self.paths()
        lines.insert(lines.index("vzeroall") + 1, "vmovdqa %ymm3, %ymm3")
        self.assertTrue(self.clear(lines))
        lines = self.paths()
        lines.insert(lines.index("vzeroall") + 1, "kmovw %eax, %k2")
        self.assertTrue(self.clear(lines))

    def test_dropping_the_avx512_clear_whole_fails(self):
        lines = ["testb $2, %r8b", "je .LBB0_2", "vzeroall", "retq", ".LBB0_2:"] + self.SSE + ["retq"]
        self.assertEqual(self.clear(lines), [f"{self.PROBE}: no path clears the AVX-512 registers"])

    def test_a_call_fails(self):
        self.assertTrue(self.clear(["callq helper"] + self.paths()))

    def clear_with_helper(self, lines, helper):
        body = "".join(line + "\n" if line.endswith(":") else f"\t{line}\n" for line in lines)
        extra = "".join(line + "\n" if line.endswith(":") else f"\t{line}\n" for line in helper)
        asm = (assembly("retq").replace(f"{self.PROBE}:\n\tretq\n", f"{self.PROBE}:\n{body}")
               + f"\n\t.type\thelper,@function\nhelper:\n{extra}\t.size helper, .-helper\n")
        return audit.full_clear_failures(asm, self.X86)

    def outlined(self, after_call=()):
        """The clear where the AVX-512 part is a function of its own (a build
        without AVX-512F): the call, then the same two paths."""
        return (["pushq %rax", "testb $8, %r8b", "je .LBB0_1", "callq helper", *after_call,
                 ".LBB0_1:", "testb $2, %r8b", "je .LBB0_2", "vzeroall", "popq %rax", "retq",
                 ".LBB0_2:"] + self.SSE + ["popq %rax", "retq"])

    def test_a_call_into_the_clear_is_followed(self):
        self.assertEqual(self.clear_with_helper(self.outlined(), self.WIDE + ["retq"]), [])

    def test_a_register_left_out_of_the_called_clear_fails(self):
        for n in range(16, 32):
            with self.subTest(f"zmm{n}"):
                wide = [l for l in self.WIDE if f"%zmm{n}," not in l]
                self.assertEqual(self.clear_with_helper(self.outlined(), wide + ["retq"]),
                                 [f"{self.PROBE}: a path to a return leaves zmm{n} not zeroed"
                                  " (AVX-512 path)"])
        for n in range(1, 8):
            with self.subTest(f"k{n}"):
                wide = [l for l in self.WIDE if f"%k{n}," not in l]
                self.assertEqual(self.clear_with_helper(self.outlined(), wide + ["retq"]),
                                 [f"{self.PROBE}: a path to a return leaves k{n} not zeroed"
                                  " (AVX-512 path)"])

    def test_a_callee_path_that_skips_part_of_the_clear_fails(self):
        # Read per path inside the callee too: the path through the branch
        # has named zmm16, so it owes all of them.
        helper = (self.WIDE[:1] + ["testb $1, %al", "je .LBB1_1"] + self.WIDE[1:]
                  + [".LBB1_1:", "retq"])
        found = self.clear_with_helper(self.outlined(), helper)
        self.assertEqual(len(found), 1, found)
        self.assertIn("zmm17", found[0])

    def test_a_write_after_the_call_fails(self):
        for write in ("vmovdqa64 %zmm0, %zmm20", "kmovw %eax, %k3"):
            with self.subTest(write):
                self.assertTrue(self.clear_with_helper(self.outlined([write]),
                                                       self.WIDE + ["retq"]))

    def test_a_callee_that_cannot_be_followed_fails(self):
        for helper in (["callq helper"] + self.WIDE + ["retq"],
                       ["callq elsewhere"] + self.WIDE + ["retq"],
                       self.WIDE + ["jmp elsewhere"],
                       self.WIDE + ["ud2"]):
            with self.subTest(helper[0] + " " + helper[-1]):
                self.assertTrue(self.clear_with_helper(self.outlined(), helper))


class Aarch64SymbolTests(unittest.TestCase):
    """The aarch64-only probes are required there and nowhere else, and
    aarch64 runs every probe that is not x86-64-only."""

    def test_required_on_aarch64_only(self):
        a64 = "aarch64-unknown-linux-gnu"
        asm = assembly().replace(f"{audit.AARCH64_ONLY[0]}:", "unrelated:")
        with self.assertRaisesRegex(ValueError, "missing probe"):
            audit.inspect(asm, a64)
        self.assertEqual(audit.inspect(asm, "x86_64-unknown-linux-gnu"), [])
        self.assertEqual(audit.inspect(asm, "riscv32imac-unknown-none-elf"), [])
        common = set(audit.symbols_for("thumbv7em-none-eabihf"))
        self.assertEqual(set(audit.symbols_for(a64)),
                         common | set(audit.AARCH64_ONLY) | set(audit.ED448)
                         | set(audit.P521_58) | set(audit.NIST_64) | set(audit.FE51)
                         | set(audit.P256_FIELD) | set(audit.P384_FIELD)
                         | set(audit.PQ_ENCODE_64))
        self.assertFalse(set(audit.AARCH64_ONLY) & set(audit.symbols_for("x86_64-unknown-linux-gnu")))
        self.assertIn(a64, audit.TARGETS)


class MachOTests(unittest.TestCase):
    """The iOS targets' Mach-O assembly is read as the ELF targets' is: the
    same findings, no fewer, from the compiler's other spelling."""

    IOS = "aarch64-apple-ios"

    @staticmethod
    def macho(instruction="ret", overrides=None, extra=""):
        """Every probe as Apple's assembler prints it: `_name`, CFI, no
        `.type` or `.size`. `overrides` replaces chosen probes' bodies."""
        overrides = overrides or {}
        out = ["\t.section\t__TEXT,__text,regular,pure_instructions"]
        for name in audit.SYMBOLS:
            body = overrides.get(name, f"\t{instruction}")
            out.append(f"\t.globl\t_{name}\n\t.p2align\t2\n_{name}:\n\t.cfi_startproc\n"
                       f"{body}\n\t.cfi_endproc\n")
        return "\n".join(out) + extra + "\n.subsections_via_symbols\n"

    def test_a_clean_file_passes(self):
        self.assertIn(self.IOS, audit.TARGETS)
        self.assertIn("aarch64-apple-ios-sim", audit.TARGETS)
        self.assertEqual(audit.inspect(audit.macho_to_elf(self.macho()), self.IOS), [])

    def test_branches_are_found(self):
        for instruction in ("b.ne LBB0_1", "cbz x0, LBB0_1", "tbnz w1, #0, Ltmp3",
                            "bl _memcpy", "blr x8", "udiv x0, x1, x2"):
            with self.subTest(instruction=instruction):
                found = audit.inspect(audit.macho_to_elf(self.macho(instruction)), self.IOS)
                self.assertEqual(len(found), len(audit.symbols_for(self.IOS)))
        found = audit.inspect(audit.macho_to_elf(self.macho("bl _memcpy")), self.IOS)
        self.assertIn("ct_reduce_q: bl memcpy", found)

    def test_a_call_is_followed_into_a_rust_function(self):
        helper = ("\t.p2align\t2\n__RNvCs0_4demo6helper:\n\t.cfi_startproc\n"
                  "\tcbz\tx0, LBB9_2\nLBB9_2:\n\tret\n\t.cfi_endproc\n")
        asm = self.macho(overrides={"ct_reduce_q": "\tbl\t__RNvCs0_4demo6helper\n\tret"},
                         extra=helper)
        self.assertEqual(audit.inspect(audit.macho_to_elf(asm), self.IOS),
                         ["ct_reduce_q -> _RNvCs0_4demo6helper: cbz\tx0, .LBB9_2"])

    def test_a_function_without_cfi_is_missing(self):
        asm = self.macho().replace("_ct_reduce_q:\n\t.cfi_startproc", "_ct_reduce_q:")
        # A required name is a function wherever its label appears, so with
        # no `.size` its body never ends: refused either way.
        with self.assertRaisesRegex(ValueError, "(missing probe bodies:|unterminated function) ct_reduce_q"):
            audit.inspect(audit.macho_to_elf(asm), self.IOS)

    def test_comments_are_comments(self):
        asm = self.macho("mov\tx8, #16                 ; =0x10 bl _memcpy")
        self.assertEqual(audit.inspect(audit.macho_to_elf(asm), self.IOS), [])

    def test_the_reviewed_loop_is_excused_as_on_linux(self):
        # SHA-256's block loop, ct_sha256_armv8_compress's one excused
        # branch, with a linker hint between the compare and the branch (a
        # label there, left in, would put the two in different blocks):
        # excused once, and a second copy is one more than the ceiling.
        loop = ("\tmov\tx8, #0\nLBB0_1:\n\tadd\tx8, x8, #64\n\tcmp\tx8, #256\n"
                "Lloh0:\n\tadrp\tx9, lCPI0_0@PAGE\n\tb.ne\tLBB0_1\n")
        probe = "ct_sha256_armv8_compress"
        excused = collections.Counter()
        asm = audit.macho_to_elf(self.macho(overrides={probe: loop + "\tret"}))
        self.assertEqual(audit.inspect(asm, self.IOS, excused), [])
        self.assertEqual(excused, {(probe, "counter loop"): 1})
        self.assertEqual(audit.over_ceiling(self.IOS, excused), [])
        twice = loop + loop.replace("LBB0_1", "LBB0_2") + "\tret"
        excused = collections.Counter()
        asm = audit.macho_to_elf(self.macho(overrides={probe: twice}))
        self.assertEqual(audit.inspect(asm, self.IOS, excused), [])
        self.assertEqual(len(audit.over_ceiling(self.IOS, excused)), 1)

    def test_apple_builds_print_generic_neon_syntax(self):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(audit, "build_root", return_value=Path(directory)):
            calls = []

            def run(args, **_):
                out = next(a for a in args if a.startswith("--emit=asm="))
                Path(out.removeprefix("--emit=asm=")).write_text(self.macho(), encoding="utf-8")
                calls.append(args)
            with mock.patch.object(audit.subprocess, "run", side_effect=run):
                asm = audit.build_probe(self.IOS)
                self.assertIn("llvm-args=-aarch64-neon-syntax=generic", calls[-1])
                self.assertIn("\t.type\tct_reduce_q,@function", asm)
                audit.build_probe("aarch64-linux-android")
                self.assertNotIn("llvm-args=-aarch64-neon-syntax=generic", calls[-1])


class LiteralPoolTests(unittest.TestCase):
    """A Thumb jump over a constant pool is excused in the Ed25519 probes,
    and nothing that merely resembles one is."""

    M0 = "thumbv6m-none-eabi"

    def ed25519(self, body, probe=None):
        probe = probe or audit.ED25519[0]
        return assembly("bx lr").replace(f"{probe}:\n\tbx lr\n", f"{probe}:\n{body}")

    POOL = ("\tb\t.LBB0_2\n\t.p2align\t2\n.LCPI0_0:\n\t.long\t666643\n"
            ".LBB0_2:\n\tbx lr\n")

    def test_a_jump_over_a_pool_is_excused_and_counted(self):
        excused = collections.Counter()
        self.assertEqual(audit.inspect(self.ed25519(self.POOL), self.M0, excused), [])
        self.assertEqual(excused["literal-pool jump"], 1)

    def test_a_jump_over_code_is_not(self):
        body = self.POOL.replace("\t.long\t666643\n", "\tadds r0, r0, r1\n")
        self.assertTrue(audit.inspect(self.ed25519(body), self.M0))

    def test_a_conditional_jump_over_a_pool_is_not(self):
        body = self.POOL.replace("\tb\t.LBB0_2", "\tbne\t.LBB0_2")
        self.assertTrue(audit.inspect(self.ed25519(body), self.M0))

    def test_a_jump_elsewhere_is_not(self):
        body = self.POOL.replace(".LBB0_2:\n", ".LBB0_3:\n")
        self.assertTrue(audit.inspect(self.ed25519(body), self.M0))

    def test_only_the_ed25519_probes_get_it(self):
        body = self.POOL
        probe = audit.SYMBOLS[0]
        asm = assembly("bx lr").replace(f"{probe}:\n\tbx lr\n", f"{probe}:\n{body}")
        self.assertTrue(audit.inspect(asm, self.M0))

    def test_more_than_the_ceiling_fails(self):
        excused = collections.Counter({"literal-pool jump": 13})
        self.assertTrue(audit.over_ceiling(self.M0, excused))


class ExcuseTests(unittest.TestCase):
    """The 32-bit P-256 findings are excused by rule, and only those."""

    M0, M4, RV = "thumbv6m-none-eabi", "thumbv7em-none-eabihf", "riscv32imac-unknown-none-elf"

    def p256(self, lines, target, probe=None):
        """Every probe a clean body, and one probe, a P-256 one unless named,
        the given instructions."""
        clean = "bx lr" if target.startswith("thumb") else "ret"
        probe = probe or audit.P256[0]
        body = "".join(f"\t{line}\n" for line in lines)
        return assembly(clean).replace(f"{probe}:\n\t{clean}\n", f"{probe}:\n{body}")

    def run_on(self, lines, target, probe=None):
        excused = collections.Counter()
        return audit.inspect(self.p256(lines, target, probe), target, excused), excused

    def test_the_reviewed_loop_shapes_are_excused(self):
        cases = {
            self.M4: ["subs r2, #1", "str r1, [sp, #120]", "bne.w .LBB1_1", "bx lr"],
            self.M0: ["adds r1, #8", "cmp r1, #32", "ldr r2, [sp, #88]", "beq .LBB1_2",
                      "b .LBB1_1", "bx lr"],
            self.RV: ["addi t2, sp, 84", "bne t1, t2, .LBB1_1", "addi a0, sp, 84", "li a2, 40",
                      "li a1, 0", "call memset", "ret"],
        }
        for target, lines in cases.items():
            with self.subTest(target=target):
                failures, excused = self.run_on(lines, target)
                self.assertEqual(failures, [])
                self.assertTrue(excused)

    def test_a_branch_on_a_value_is_not_excused(self):
        cases = {
            self.M4: ["cmp r0, #0", "bne.w .LBB1_1", "bx lr"],
            self.M4 + " ": ["subs r0, r0, r1", "bne.w .LBB1_1", "bx lr"],
            self.M0: ["cmp r0, #32", "beq .LBB1_2", "bx lr"],
            self.RV: ["bne a0, a1, .LBB1_1", "ret"],
        }
        for target, lines in cases.items():
            with self.subTest(target=target):
                failures, _ = self.run_on(lines, target.strip())
                self.assertEqual(len(failures), 1, failures)

    def test_a_memset_of_a_computed_length_is_not_excused(self):
        failures, _ = self.run_on(["addi a0, sp, 84", "mv a2, s1", "call memset", "ret"], self.RV)
        self.assertEqual(len(failures), 1, failures)

    def test_rules_apply_only_to_p256_probes_on_32_bit_targets(self):
        failures, _ = self.run_on(["subs r2, #1", "bne.w .LBB1_1", "bx lr"], self.M4, "ct_reduce_q")
        self.assertEqual(len(failures), 1, failures)
        self.assertNotIn(audit.TARGETS[0], audit.EXCUSE_CEILINGS)

    def test_excusing_more_than_was_reviewed_fails(self):
        ceiling = audit.EXCUSE_CEILINGS[self.M4]["counter loop"]
        over = collections.Counter({"counter loop": ceiling + 1})
        self.assertEqual(len(audit.over_ceiling(self.M4, over)), 1)
        self.assertEqual(audit.over_ceiling(self.M4, collections.Counter({"counter loop": 1})), [])
        self.assertEqual(len(audit.over_ceiling(self.M4, collections.Counter({"new rule": 1}))), 1)

    def test_a_runtime_routine_is_followed_into_its_disassembly(self):
        call = ["bl __aeabi_lmul", "bx lr"]
        clean = ["\tmuls r1, r2, r1", "\tpop {r4, pc}"]
        branchy = ["\tcmp r0, #0", "\tbeq .LBB0_1"]
        with mock.patch.object(audit, "external_body", return_value=clean):
            self.assertEqual(self.run_on(call, self.M0)[0], [])
        with mock.patch.object(audit, "external_body", return_value=branchy):
            failures = self.run_on(call, self.M0)[0]
            self.assertTrue(failures and all("-> __aeabi_lmul" in f for f in failures), failures)
        # Only where it is listed: on Cortex-M4 the same call stays forbidden.
        self.assertEqual(len(self.run_on(call, self.M4)[0]), 1)


class X86LoopTests(unittest.TestCase):
    """On x86-64 a loop over a counter is excused, in the probes listed in
    X86_EXCUSE_CEILINGS and up to their ceilings, and nothing that only looks
    like one is."""

    X86 = "x86_64-unknown-linux-gnu"
    IFMA = "ct_rsa_ifma_amm_2048"   # ceiling: one counter loop, nothing else
    ADX = "ct_rsa_adx_mont_mul_2048"
    CIOS = "ct_rsa_cios_2048"

    def run_on(self, lines, probe=None):
        probe = probe or self.ADX
        body = "".join(line + "\n" if line.endswith(":") else f"\t{line}\n" for line in lines)
        asm = assembly("retq").replace(f"{probe}:\n\tretq\n", f"{probe}:\n{body}")
        self.assertIn(body, asm)
        excused = collections.Counter()
        failures = audit.inspect(asm, self.X86, excused)
        return failures + audit.over_ceiling(self.X86, excused), excused

    DEC = ["movl $32, %r9d", ".LBB0_1:", "movq (%rsi), %rax", "addq %rax, %rdx",
           "leaq 8(%rsi), %rsi", "decq %r9", "jne .LBB0_1", "retq"]
    CMP = ["xorl %ecx, %ecx", ".LBB0_1:", "addq (%rsi,%rcx,8), %rax", "adcq $0, %rdx",
           "addq $2, %rcx", "cmpq $32, %rcx", "jne .LBB0_1", "retq"]
    JRCXZ = ["movq $-32, %rcx", ".Ltmp0:", "mulxq (%rsi,%rcx,8), %rax, %r15",
             "adcxq (%rdi,%rcx,8), %rax", "adoxq %rbp, %rax", "movq %rax, (%rdi,%rcx,8)",
             "leaq 4(%rcx), %rcx", "jrcxz .Ltmp1", "jmp .Ltmp0", ".Ltmp1:", "retq"]

    def test_the_counter_shapes_are_excused(self):
        cases = {
            "dec/jne": (self.DEC, {"counter loop": 1}),
            "cmp counter, imm": (self.CMP, {"counter loop": 1}),
            "jrcxz": (self.JRCXZ, {"counter loop": 1, "unconditional jump": 1}),
            "cmp counter, fixed register": (
                ["movl $256, %r8d", "xorl %ecx, %ecx", ".LBB0_1:", "addq (%rsi,%rcx), %rax",
                 "addq $8, %rcx", "cmpq %rcx, %r8", "jne .LBB0_1", "retq"], {"counter loop": 1}),
            "exit from the middle": (
                ["xorl %ebp, %ebp", "jmp .LBB0_1", ".LBB0_2:", "incq %rbp",
                 "cmpq $32, %rbp", "je .LBB0_3", ".LBB0_1:", "addq (%rsi,%rbp,8), %rax",
                 "jmp .LBB0_2", ".LBB0_3:", "retq"], {"counter loop": 1, "unconditional jump": 2}),
            "constant memset": (
                ["leaq 8(%rsp), %rdi", "movl $528, %edx", "xorl %esi, %esi",
                 "callq *memset@GOTPCREL(%rip)", "retq"], {"constant memset": 1}),
            # The buffer at the stack pointer itself, as ct_rsa_cios_2048's
            # accumulator is once nothing else in the frame sits below it.
            "constant memset at rsp": (
                ["movq %rsp, %rdi", "movl $272, %edx", "xorl %esi, %esi",
                 "callq *memset@GOTPCREL(%rip)", "retq"], {"constant memset": 1}),
        }
        for name, (lines, rules) in cases.items():
            # The MULX/ADX probe no longer clears a buffer, and has no memset
            # ceiling; CIOS still zeroes its accumulator, and has one.
            probe = self.CIOS if name.startswith("constant memset") else self.ADX
            with self.subTest(name):
                failures, excused = self.run_on(lines, probe)
                self.assertEqual(failures, [])
                self.assertEqual(excused, collections.Counter(
                    {(probe, rule): count for rule, count in rules.items()}))

    def test_a_memset_not_at_the_stack_pointer_is_not_excused(self):
        # On the CIOS probe, which has a memset ceiling, so that only the rule
        # can refuse these: a destination copied from a register other than
        # rsp, an argument or the frame pointer, is not a fixed stack buffer.
        for reg in ("%r8", "%rbp"):
            with self.subTest(reg):
                failures, excused = self.run_on(
                    [f"movq {reg}, %rdi", "movl $272, %edx", "xorl %esi, %esi",
                     "callq *memset@GOTPCREL(%rip)", "retq"], self.CIOS)
                self.assertTrue(failures, reg)
                self.assertNotIn((self.CIOS, "constant memset"), excused)

    def test_a_branch_on_anything_but_a_counter_is_not(self):
        cases = {
            "on a loaded value": [
                ".LBB0_1:", "movq (%rsi,%rcx,8), %rax", "incq %rcx", "testq %rax, %rax",
                "jne .LBB0_1", "retq"],
            "on a carry": [
                "movl $32, %r9d", ".LBB0_1:", "decq %r9", "adcq (%rsi), %rax", "jb .LBB0_1",
                "retq"],
            "on a borrow out of sbb": [
                ".LBB0_1:", "subq $1, %r9", "sbbq %rdx, %rax", "jne .LBB0_1", "retq"],
            "counter also written from data": [
                ".LBB0_1:", "movq (%rsi), %rax", "addq %rax, %r9", "decq %r9", "jne .LBB0_1",
                "retq"],
            "counter moved into from data": [
                ".LBB0_1:", "decq %r9", "cmovneq (%rsi), %r9", "testq %r9, %r9",
                "jne .LBB0_1", "retq"],
            "counter written by mul": [
                ".LBB0_1:", "mulq (%rsi)", "decq %rdx", "jne .LBB0_1", "retq"],
            "cmp against a register written in the loop": [
                ".LBB0_1:", "addq $1, %rcx", "movq (%rsi), %rdx", "cmpq %rdx, %rcx",
                "jne .LBB0_1", "retq"],
            "cmp against memory": [
                ".LBB0_1:", "addq $1, %rcx", "cmpq (%rsi), %rcx", "jne .LBB0_1", "retq"],
            "a never-stepped register": [
                ".LBB0_1:", "addq (%rsi), %rax", "cmpq $0, %r9", "jne .LBB0_1", "retq"],
            "outside any loop": ["decq %r9", "jne .LBB0_1", "addq %rax, %rax", ".LBB0_1:", "retq"],
            "a call in the loop": [
                ".LBB0_1:", "callq helper", "decq %r9", "jne .LBB0_1", "retq"],
            "jrcxz with rcx loaded in the loop": [
                ".Ltmp0:", "movq (%rsi), %rcx", "leaq 4(%rcx), %rcx", "jrcxz .Ltmp1",
                "jmp .Ltmp0", ".Ltmp1:", "retq"],
            "a jump to a register": ["jmpq *%rax", "retq"],
            "memset of a computed length": [
                "leaq 8(%rsp), %rdi", "movq %r8, %rdx", "xorl %esi, %esi",
                "callq *memset@GOTPCREL(%rip)", "retq"],
            "memset of a pointer argument": [
                "movq %r8, %rdi", "movl $528, %edx", "xorl %esi, %esi",
                "callq *memset@GOTPCREL(%rip)", "retq"],
        }
        helper = "\t.type helper,@function\nhelper:\n\tretq\n\t.size helper, .-helper\n"
        for name, lines in cases.items():
            with self.subTest(name):
                probe = self.ADX
                body = "".join(line + "\n" if line.endswith(":") else f"\t{line}\n"
                               for line in lines)
                asm = assembly("retq").replace(f"{probe}:\n\tretq\n", f"{probe}:\n{body}")
                asm += "\n" + helper
                excused = collections.Counter()
                failures = audit.inspect(asm, self.X86, excused)
                failures += audit.over_ceiling(self.X86, excused)
                self.assertTrue(failures, name)
                self.assertFalse(excused.get((probe, "counter loop")), (name, excused))

    HELPER = ("\t.type _RNv4test6helper,@function\n_RNv4test6helper:\n\tretq\n"
              "\t.size _RNv4test6helper, .-_RNv4test6helper\n")
    # A symbol defined in the file under a name written by hand.
    HAND = "\t.type helper,@function\nhelper:\n\tretq\n\t.size helper, .-helper\n"

    def run_with_helper(self, lines, helper_body="retq"):
        probe = self.ADX
        body = "".join(line + "\n" if line.endswith(":") else f"\t{line}\n" for line in lines)
        asm = assembly("retq").replace(f"{probe}:\n\tretq\n", f"{probe}:\n{body}")
        asm += "\n" + self.HELPER.replace("\tretq\n", f"\t{helper_body}\n") + "\n" + self.HAND
        excused = collections.Counter()
        failures = audit.inspect(asm, self.X86, excused)
        return failures + audit.over_ceiling(self.X86, excused), excused

    def test_a_call_to_a_function_in_the_file_keeps_a_preserved_counter(self):
        # As `square_n` compiles: the counter in ebx, a call to `square`.
        for counter in ("%ebx", "%rbp", "%r12", "%r15d"):
            with self.subTest(counter):
                failures, excused = self.run_with_helper([
                    f"movl $48, {counter}", ".LBB0_1:", "movq %r15, %rdi", "callq _RNv4test6helper",
                    f"decl {counter}", "jne .LBB0_1", "retq"])
                self.assertEqual(failures, [])
                self.assertEqual(excused, collections.Counter({(self.ADX, "counter loop"): 1}))

    def test_but_not_one_the_call_may_change(self):
        cases = {
            "counter in a caller-saved register": [
                ".LBB0_1:", "callq _RNv4test6helper", "decq %r9", "jne .LBB0_1", "retq"],
            "counter in rcx": [".LBB0_1:", "callq _RNv4test6helper", "decq %rcx", "jne .LBB0_1", "retq"],
            "a call through a register": [
                ".LBB0_1:", "callq *%rax", "decl %ebx", "jne .LBB0_1", "retq"],
            "a call to memcpy": [
                ".LBB0_1:", "callq *memcpy@GOTPCREL(%rip)", "decl %ebx", "jne .LBB0_1", "retq"],
            "a call to a symbol not in the file": [
                ".LBB0_1:", "callq elsewhere", "decl %ebx", "jne .LBB0_1", "retq"],
            "flags set before the call": [
                ".LBB0_1:", "decl %ebx", "callq _RNv4test6helper", "jne .LBB0_1", "retq"],
            "a callee named by hand": [
                ".LBB0_1:", "callq helper", "decl %ebx", "jne .LBB0_1", "retq"],
        }
        for name, lines in cases.items():
            with self.subTest(name):
                failures, excused = self.run_with_helper(lines)
                self.assertTrue(failures, name)
                self.assertFalse(excused.get((self.ADX, "counter loop")), (name, excused))

    def test_the_callee_is_still_read(self):
        failures, _ = self.run_with_helper([
            "movl $48, %ebx", ".LBB0_1:", "callq _RNv4test6helper", "decl %ebx", "jne .LBB0_1", "retq"],
            helper_body="jne .L9")
        self.assertEqual(failures, [f"{self.ADX} -> _RNv4test6helper: jne .L9"])

    def test_intel_syntax_gets_no_excuse(self):
        failures, _ = self.run_on([".intel_syntax noprefix", "mov r9d, 32", ".LBB0_1:",
                                   "dec r9", "jne .LBB0_1", ".att_syntax", "retq"])
        self.assertEqual(len(failures), 1, failures)

    def test_one_more_than_the_ceiling_fails(self):
        # Two counter loops in the IFMA probe, whose ceiling is one.
        two = self.DEC[:-1] + [line.replace("LBB0_1", "LBB0_2") for line in self.DEC]
        failures, excused = self.run_on(two, self.IFMA)
        self.assertEqual(excused[(self.IFMA, "counter loop")], 2)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("more than the 1 reviewed", failures[0])
        self.assertEqual(self.run_on(self.DEC, self.IFMA)[0], [])
        # And a rule the probe was not reviewed for at all.
        failures, _ = self.run_on(self.JRCXZ, self.IFMA)
        self.assertEqual(failures, [f"{self.IFMA}: jmp .Ltmp0"])
        for probe, rules in audit.X86_EXCUSE_CEILINGS.items():
            for rule, ceiling in rules.items():
                with self.subTest(probe=probe, rule=rule):
                    self.assertEqual(audit.over_ceiling(
                        self.X86, collections.Counter({(probe, rule): ceiling})), [])
                    self.assertEqual(len(audit.over_ceiling(
                        self.X86, collections.Counter({(probe, rule): ceiling + 1}))), 1)

    def test_a_probe_not_listed_excuses_nothing(self):
        for lines in (self.DEC, self.CMP, self.JRCXZ):
            with self.subTest(lines[0]):
                failures, excused = self.run_on(lines, "ct_reduce_q")
                self.assertTrue(failures)
                self.assertFalse(excused)
        self.assertNotIn("ct_reduce_q", audit.X86_EXCUSE_CEILINGS)
        self.assertTrue(set(audit.X86_EXCUSE_CEILINGS)
                        <= set(audit.X86_ONLY) | set(audit.ED448) | set(audit.P521_58)
                        | set(audit.NIST_64) | set(audit.X86_ADX_BUILD)
                        | set(audit.P384_FIELD) | set(audit.PQ_ENCODE_64))
        self.assertEqual(len(audit.over_ceiling(
            self.X86, collections.Counter({("ct_reduce_q", "counter loop"): 1}))), 1)

    def test_a_counter_branch_inside_the_loop_is_not(self):
        # Neither an exit nor the back edge: it picks a path within the
        # iteration. The back edge is excused; this one is not.
        failures, excused = self.run_on([
            "xorl %ecx, %ecx", ".LBB0_1:", "incq %rcx", "cmpq $7, %rcx", "jne .LBB0_2",
            "addq (%rsi), %rax",
            ".LBB0_2:", "cmpq $32, %rcx", "jne .LBB0_1", "retq"])
        self.assertEqual(failures, [f"{self.ADX}: jne .LBB0_2"])
        self.assertEqual(excused[(self.ADX, "counter loop")], 1)


class RoundCountDispatchTests(unittest.TestCase):
    """The round-count dispatch rule: a `je` or `jne` straight after
    `cmp $10` or `cmp $12` on a register is excused in the four 512-bit
    AES-GCM probes listed under it, and nowhere else."""

    X86 = "x86_64-unknown-linux-gnu"
    PROBE = "ct_gcm_vaes512_seal"   # ceiling: round-count dispatch 2
    ADX = "ct_rsa_adx_mont_mul_2048"

    def run_on(self, lines, probe):
        return X86LoopTests.run_on(self, lines, probe)

    def test_a_dispatch_on_10_or_12_rounds_is_excused(self):
        for lines in (["cmpq $10, %r11", "je .LBB0_1", ".LBB0_1:", "retq"],
                      ["cmpq $12, %r11", "jne .LBB0_1", ".LBB0_1:", "retq"],
                      ["cmpl $10, %ebx", "je .LBB0_1", ".LBB0_1:", "retq"]):
            with self.subTest(lines[0]):
                failures, excused = self.run_on(lines, self.PROBE)
                self.assertEqual(failures, [])
                self.assertEqual(excused, collections.Counter(
                    {(self.PROBE, "round-count dispatch"): 1}))

    def test_another_count_is_not_excused(self):
        failures, excused = self.run_on(
            ["cmpq $11, %r11", "je .LBB0_1", ".LBB0_1:", "retq"], self.PROBE)
        self.assertEqual(failures, [f"{self.PROBE}: je .LBB0_1"])
        self.assertFalse(excused)

    def test_a_branch_with_no_compare_before_it_is_not(self):
        failures, excused = self.run_on(
            ["xorl %eax, %eax", "je .LBB0_1", ".LBB0_1:", "retq"], self.PROBE)
        self.assertEqual(failures, [f"{self.PROBE}: je .LBB0_1"])
        self.assertFalse(excused)

    def test_only_the_probes_listed_get_it(self):
        failures, excused = self.run_on(
            ["cmpq $10, %r11", "je .LBB0_1", ".LBB0_1:", "retq"], self.ADX)
        self.assertEqual(failures, [f"{self.ADX}: je .LBB0_1"])
        self.assertFalse(excused)
        for probe in ("ct_gcm_vaes512_seal", "ct_gcm_vaes512_open",
                      "ct_gcm_vaes512x32_seal", "ct_gcm_vaes512x32_open"):
            with self.subTest(probe):
                self.assertIn("round-count dispatch", audit.X86_EXCUSE_CEILINGS[probe])


class LoopCountGuardTests(unittest.TestCase):
    """The loop-count guard rule: a `je`/`jne` right after `dec r`, outside a
    loop whose counter is `r`, that jumps past the loop's back edge, is excused
    in the probes listed under it, and nowhere else."""

    X86 = "x86_64-unknown-linux-gnu"
    PROBE = "ct_gcm_vaes512x32_seal"   # ceiling: loop-count guard 1

    def run_on(self, lines, probe):
        return X86LoopTests.run_on(self, lines, probe)

    # As the 32-block kernel compiles: the count of 512-byte groups set from a
    # constant, then the guard, then the loop.
    def loop(self, guard_reg="r10", back_reg="r10"):
        return ["movl $2, %r10d", "movl $2, %r9d", f"decq %{guard_reg}", "je .LBB0_2", ".LBB0_1:", "movq (%rsi), %rax",
                "addq %rax, %rdx", f"decq %{back_reg}", "jne .LBB0_1", ".LBB0_2:", "retq"]

    def test_a_back_edge_after_another_loop_is_not_a_guard(self):
        # The second loop's back edge is `dec r10; jne` and lands past the first
        # loop's back edge, the same shape as a guard, but it is within a loop.
        lines = self.loop()[4:9] + [".LBB0_2:", "movq (%rsi), %rax", "decq %r10", "jne .LBB0_2", "retq"]
        failures, excused = self.run_on(["movl $3, %r10d", "decq %r10"] + lines, self.PROBE)
        self.assertNotIn((self.PROBE, "loop-count guard"), excused)
        self.assertEqual(excused[(self.PROBE, "counter loop")], 2)

    def test_the_real_shape_is_excused(self):
        failures, excused = self.run_on(self.loop(), self.PROBE)
        self.assertEqual(failures, [])
        self.assertEqual(excused, collections.Counter(
            {(self.PROBE, "loop-count guard"): 1, (self.PROBE, "counter loop"): 1}))

    def test_a_guard_on_a_different_register_is_not(self):
        failures, excused = self.run_on(self.loop(guard_reg="r9"), self.PROBE)
        self.assertEqual(failures, [f"{self.PROBE}: je .LBB0_2"])
        self.assertNotIn((self.PROBE, "loop-count guard"), excused)

    def test_a_guard_into_the_loop_is_not(self):
        # Jumping to the loop's header, not past its back edge.
        lines = self.loop()
        lines[3] = "je .LBB0_1"
        failures, excused = self.run_on(lines, self.PROBE)
        self.assertEqual(failures, [f"{self.PROBE}: je .LBB0_1"])
        self.assertNotIn((self.PROBE, "loop-count guard"), excused)

    def test_a_probe_not_listed_excuses_nothing(self):
        failures, excused = self.run_on(self.loop(), "ct_reduce_q")
        self.assertIn("ct_reduce_q: je .LBB0_2", failures)
        self.assertFalse([k for k in excused if k[1] == "loop-count guard"])
        self.assertNotIn("ct_reduce_q", audit.X86_EXCUSE_CEILINGS)

    def test_the_listed_ceiling_is_one(self):
        self.assertEqual(audit.X86_EXCUSE_CEILINGS[self.PROBE]["loop-count guard"], 1)


class AdxBuildProbeTests(unittest.TestCase):
    """X86_ADX_BUILD: probes compiled and read only in the BMI2+ADX build."""

    X86 = "x86_64-unknown-linux-gnu"

    def test_read_in_the_adx_build_only(self):
        self.assertIn(("x86_64-unknown-linux-gnu", ("bmi2", "adx")), audit.FEATURE_BUILDS)
        self.assertEqual(audit.FEATURE_BUILDS[("x86_64-unknown-linux-gnu", ("bmi2", "adx"))],
                         audit.X86_ADX_BUILD)
        for probe in audit.X86_ADX_BUILD:
            self.assertNotIn(probe, audit.SYMBOLS)
            for target in audit.TARGETS:
                self.assertNotIn(probe, audit.symbols_for(target))

    def test_the_whole_multiplications_are_read_there(self):
        # P-384's and P-256's on MULX/ADX, and both on AVX-512 IFMA, whose
        # `Fp` arithmetic is chosen by `has_adx`.
        self.assertEqual(set(audit.X86_ADX_BUILD), {
            "ct_p384_mul_scalar", "ct_p256_mul_scalar",
            "ct_p256_ifma_mul_scalar", "ct_p384_ifma_mul_scalar"})
        for probe in audit.X86_ADX_BUILD:
            self.assertIn(probe, audit.X86_EXCUSE_CEILINGS)

    def test_a_probe_named_for_reading_is_required(self):
        with self.assertRaisesRegex(ValueError, "missing probe bodies: ct_p256_ifma_mul_scalar, "):
            audit.inspect(assembly(), self.X86, only=audit.X86_ADX_BUILD)
        for probe in audit.X86_ADX_BUILD:
            others = "\n".join(f"{n}:\n\tret\n\t.size {n}, .-{n}"
                               for n in audit.X86_ADX_BUILD if n != probe)
            with self.subTest(probe), \
                    self.assertRaisesRegex(ValueError, f"missing probe bodies: {probe}$"):
                audit.inspect(assembly() + "\n" + others, self.X86, only=audit.X86_ADX_BUILD)

    def test_the_build_turns_every_feature_on(self):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.dict(audit.os.environ, {"CARGO_TARGET_DIR": directory}):
            seen = {}
            fake = fake_toolchain(assembly())

            def compiler(command, **kwargs):
                if command[0] == "llc":
                    # The features reach llc's target machine too, as rustc
                    # gives them to its own.
                    seen["mattr"] = [a for a in command if a.startswith("-mattr=")]
                else:
                    seen["flags"] = kwargs["env"]["CARGO_ENCODED_RUSTFLAGS"]
                    seen["dir"] = command[command.index("--target-dir") + 1]
                return fake(command, **kwargs)

            with mock.patch.object(audit.subprocess, "run", side_effect=compiler), no_llc():
                audit.build_probe(self.X86, ("bmi2", "adx"))
            self.assertEqual(seen["flags"], "-Ctarget-feature=+bmi2,+adx")
            self.assertEqual(seen["mattr"], ["-mattr=+bmi2,+adx"])
            self.assertTrue(seen["dir"].endswith("bmi2+adx"))
            self.assertTrue((Path(directory) / "ct-audit/probes"
                             / f"{self.X86}+bmi2+adx.s").is_file())
            with mock.patch.object(audit.subprocess, "run", side_effect=compiler), no_llc():
                audit.build_probe(self.X86, ("avx512f",))
            self.assertEqual(seen["flags"], "-Ctarget-feature=+avx512f")
            self.assertEqual(seen["mattr"], ["-mattr=+avx512f"])
            self.assertTrue(seen["dir"].endswith("avx512f"))


class StackCopyTests(unittest.TestCase):
    """The stack copy rule: memcpy and memset of a constant length at stack
    addresses are excused, in the probes listed under it; a copy whose length
    or address could come from anything else is not."""

    X86 = "x86_64-unknown-linux-gnu"
    PROBE = "ct_p384_mul_scalar"
    HELPER = ("\t.type _RNv4test6helper,@function\n_RNv4test6helper:\n\tretq\n"
              "\t.size _RNv4test6helper, .-_RNv4test6helper\n")

    def run_on(self, lines, probe=PROBE):
        body = "".join(line + "\n" if line.endswith(":") else f"\t{line}\n" for line in lines)
        if probe in audit.SYMBOLS:
            asm = assembly("retq").replace(f"{probe}:\n\tretq\n", f"{probe}:\n{body}")
        else:
            asm = assembly("retq") + f"\n{probe}:\n{body}\t.size {probe}, .-{probe}\n"
        asm += "\n" + self.HELPER
        excused = collections.Counter()
        failures = audit.inspect(asm, self.X86, excused, only=[probe])
        return failures + audit.over_ceiling(self.X86, excused), excused

    # As the multiplication compiles: the GOT entry loaded once into a
    # callee-saved register, the destinations computed into others before the
    # first call, a call to a Rust function between, the length set before
    # each call, and a loop that steps the destination by a constant.
    SHAPE = ["movq memcpy@GOTPCREL(%rip), %rbx", "leaq 3888(%rsp), %rdi",
             "leaq 1584(%rsp), %rsi", "movl $133, %edx", "callq *%rbx",
             "leaq 1728(%rsp), %rdi", "leaq 1872(%rsp), %r14", "leaq 4032(%rsp), %r15",
             "movl $144, %edx", "movq %r15, %rsi", "callq *%rbx",
             "movl $144, %edx", "movq %r14, %rdi", "movq %r15, %rsi", "callq *%rbx",
             "callq _RNv4test6helper",
             "leaq 3600(%rsp), %r13", "movl $1, %r12d", ".LBB0_1:", "addq $144, %r13",
             "movl $144, %edx", "movq %r13, %rdi", "movq %r15, %rsi", "callq *%rbx",
             "incq %r12", "cmpq $16, %r12", "jne .LBB0_1",
             "leaq 4032(%rsp), %rdi", "leaq 1584(%rsp), %r14", "movl $2304, %edx",
             "movq %r14, %rsi", "callq *memcpy@GOTPCREL(%rip)",
             "leaq 1584(%rsp), %rdi", "movq memset@GOTPCREL(%rip), %rbx", "movl $1536, %edx",
             "xorl %esi, %esi", "callq *%rbx", "retq"]

    def test_the_real_shape_passes(self):
        failures, excused = self.run_on(self.SHAPE)
        self.assertEqual(failures, [])
        self.assertEqual(excused, collections.Counter(
            {(self.PROBE, "stack copy"): 6, (self.PROBE, "counter loop"): 1}))

    def variant(self, old, new):
        k = self.SHAPE.index(old)
        return self.SHAPE[:k] + new + self.SHAPE[k + 1:]

    def test_a_secret_dependent_copy_is_not(self):
        cases = {
            # The entry a secret digit selects, copied out by its address.
            "source indexed by a loaded value": self.variant(
                "leaq 1584(%rsp), %rsi",
                ["movzbl (%rdx), %eax", "imulq $96, %rax, %rax", "leaq 1584(%rsp,%rax), %rsi"]),
            "source offset by a loaded value": self.variant(
                "leaq 1584(%rsp), %rsi", ["leaq 1584(%rsp), %rsi", "addq (%rcx), %rsi"]),
            "source a pointer argument": self.variant(
                "leaq 1584(%rsp), %rsi", ["movq %r8, %rsi"]),
            "destination from memory": self.variant(
                "leaq 3888(%rsp), %rdi", ["movq 8(%rsp), %rdi"]),
            "destination offset from a pointer argument": self.variant(
                "leaq 3888(%rsp), %rdi", ["leaq 16(%r8), %rdi"]),
            "a length not constant": self.variant("movl $133, %edx", ["movq %rcx, %rdx"]),
            "a length set in another block": self.variant(
                "movl $133, %edx", ["movl $133, %edx", "jmp .LBB0_9", ".LBB0_9:"]),
            "a memset of a value": self.variant("xorl %esi, %esi", ["movl $1, %esi"]),
            "the register reloaded": self.variant(
                "callq _RNv4test6helper", ["callq _RNv4test6helper", "movq 8(%rsp), %rbx"]),
            "the GOT entry of another function": self.variant(
                "movq memcpy@GOTPCREL(%rip), %rbx", ["movq memmove@GOTPCREL(%rip), %rbx"]),
            "the address in a caller-saved register across a call": [
                "movq memcpy@GOTPCREL(%rip), %rax", "leaq 16(%rsp), %rdi",
                "leaq 160(%rsp), %rsi", "movl $144, %edx", "callq _RNv4test6helper",
                "leaq 16(%rsp), %rdi", "leaq 160(%rsp), %rsi", "movl $144, %edx",
                "callq *%rax", "retq"],
            # The callee-saved register is kept across a Rust function's call,
            # and not across one this cannot read.
            "a call not followed between": self.variant(
                "callq _RNv4test6helper", ["callq elsewhere"]),
            "the address loaded on one path only": [
                "testq %rcx, %rcx", "je .LBB0_2", "movq memcpy@GOTPCREL(%rip), %rbx",
                ".LBB0_2:", "leaq 16(%rsp), %rdi", "leaq 160(%rsp), %rsi",
                "movl $144, %edx", "callq *%rbx", "retq"],
            # The same, the path that loads it read first by the dataflow.
            "the address loaded on the path read first only": [
                "testq %rcx, %rcx", "je .LBB0_1", "movq memcpy@GOTPCREL(%rip), %rbx",
                "jmp .LBB0_2", ".LBB0_1:", "movq %r8, %rbx", ".LBB0_2:",
                "leaq 16(%rsp), %rdi", "leaq 160(%rsp), %rsi", "movl $144, %edx",
                "callq *%rbx", "retq"],
            "another function, called as memset is": [
                "movq strlen@GOTPCREL(%rip), %rbx", "leaq 16(%rsp), %rdi",
                "xorl %esi, %esi", "movl $8, %edx", "callq *%rbx", "retq"],
            "a length set before another call": [
                "leaq 16(%rsp), %r14", "movl $144, %edx", "callq _RNv4test6helper",
                "movq %r14, %rdi", "leaq 160(%rsp), %rsi", "callq *memcpy@GOTPCREL(%rip)",
                "retq"],
            "a stack address on one path only": [
                "movq %r8, %rdi", "testq %rcx, %rcx", "je .LBB0_2", "leaq 16(%rsp), %rdi",
                ".LBB0_2:", "leaq 160(%rsp), %rsi", "movl $144, %edx",
                "callq *memcpy@GOTPCREL(%rip)", "retq"],
        }
        copies = re.compile(r"callq\s\*(?:%r[a-z0-9]+|memcpy@GOTPCREL\(%rip\))$")
        for name, lines in cases.items():
            with self.subTest(name):
                failures, excused = self.run_on(lines)
                # A copy itself is refused, not only something near it.
                self.assertTrue(any(copies.search(f) for f in failures), (name, failures))
                # Fewer than the real shape's six, or than the one copy of
                # the short cases.
                expected = 6 if len(lines) > 20 else 1
                self.assertLess(excused[(self.PROBE, "stack copy")], expected, name)

    def test_a_probe_not_listed_excuses_nothing(self):
        failures, excused = self.run_on(self.SHAPE, "ct_reduce_q")
        self.assertEqual(sum(1 for f in failures if "call" in f), 6)
        self.assertFalse(excused.get(("ct_reduce_q", "stack copy")))

    def test_more_than_the_ceiling_fails(self):
        ceiling = audit.X86_EXCUSE_CEILINGS[self.PROBE]["stack copy"]
        lines = ["leaq 16(%rsp), %rdi", "leaq 160(%rsp), %rsi"]
        for _ in range(ceiling + 1):
            lines += ["movl $144, %edx", "callq *memcpy@GOTPCREL(%rip)",
                      "leaq 16(%rsp), %rdi", "leaq 160(%rsp), %rsi"]
        failures, excused = self.run_on(lines + ["retq"])
        self.assertEqual(excused[(self.PROBE, "stack copy")], ceiling + 1)
        self.assertEqual(len(failures), 1)
        self.assertIn("more than the", failures[0])


class SpilledCounterTests(unittest.TestCase):
    """The counter-loop rule's spilled counters: a counter kept in a stack
    slot across calls, its register used for other values in between, is a
    counter where the register holds it at the branch's flags and at the back
    edge; nothing that lets a loaded value decide the count is."""

    X86 = "x86_64-unknown-linux-gnu"
    PROBE = "ct_p384_mul_scalar"

    def run_on(self, lines, probe=PROBE):
        return StackCopyTests.run_on(self, lines, probe)

    HELPER = StackCopyTests.HELPER
    # As the window's multiples compile: the counter spilled at the top of
    # the loop, the register used as scratch after the call, reloaded,
    # stepped and compared; the multiples stored from an offset that starts
    # at zero and only grows, so above the slot.
    SHAPE = ["movq $-1, %rax", "xorl %r14d, %r14d", ".LBB0_1:", "movq %rax, 8(%rsp)",
             "callq _RNv4test6helper",
             "movq 4176(%rsp), %rax", "movq %rax, 1472(%rsp,%r14,2)", "movq 128(%rsp), %rax",
             "movq %rax, 4128(%rsp)", "movq 8(%rsp), %rax", "addq $2, %rax",
             "addq $144, %r14", "cmpq $13, %rax", "jb .LBB0_1", "retq"]

    def test_the_real_shape_passes(self):
        failures, excused = self.run_on(self.SHAPE)
        self.assertEqual(failures, [])
        self.assertEqual(excused, collections.Counter({(self.PROBE, "counter loop"): 1}))

    def variant(self, old, new):
        k = self.SHAPE.index(old)
        return self.SHAPE[:k] + new + self.SHAPE[k + 1:]

    def test_a_count_from_a_value_is_not(self):
        cases = {
            "reloaded from another slot": self.variant(
                "movq 8(%rsp), %rax", ["movq 16(%rsp), %rax"]),
            "not reloaded": self.variant("movq 8(%rsp), %rax", []),
            "never stepped": self.variant("addq $2, %rax", []),
            # The flags read while it held the counter, but a value carried
            # round the back edge into the next iteration's spill.
            "a value moved in after the compare": self.variant(
                "jb .LBB0_1", ["movq (%rsi), %rax", "jb .LBB0_1"]),
            "the slot overwritten": self.variant(
                "movq 8(%rsp), %rax", ["movq %rcx, 8(%rsp)", "movq 8(%rsp), %rax"]),
            "the slot partly overwritten": self.variant(
                "movq 8(%rsp), %rax", ["movb %cl, 12(%rsp)", "movq 8(%rsp), %rax"]),
            "a value spilled in its place": self.variant(
                "movq %rax, 8(%rsp)", ["movq (%rsi), %rax", "movq %rax, 8(%rsp)"]),
            "a value moved in after the reload": self.variant(
                "addq $2, %rax", ["cmovneq (%rsi), %rax", "addq $2, %rax"]),
            "the reload of half the register": self.variant(
                "movq 8(%rsp), %rax", ["movl 8(%rsp), %eax"]),
            # Right at the back edge, but not where the flags were set.
            "compared while it held a value": self.variant(
                "cmpq $13, %rax", ["movq %rax, 8(%rsp)", "movq (%rsi), %rax", "cmpq $13, %rax",
                                   "movq 8(%rsp), %rax"]),
            "reloaded on one path only": self.variant(
                "movq 8(%rsp), %rax",
                ["testq %rcx, %rcx", "je .LBB0_2", "movq 8(%rsp), %rax", ".LBB0_2:"]),
            "the stack pointer moved": self.variant(
                "callq _RNv4test6helper", ["pushq %rbx", "callq _RNv4test6helper",
                                           "popq %rbx"]),
            "a call not followed": self.variant(
                "callq _RNv4test6helper", ["callq *%r12"]),
        }
        for name, lines in cases.items():
            with self.subTest(name):
                failures, excused = self.run_on(lines)
                self.assertIn(f"{self.PROBE}: jb .LBB0_1", failures, name)
                self.assertFalse(excused.get((self.PROBE, "counter loop")), (name, excused))

    def test_a_probe_not_listed_excuses_nothing(self):
        failures, excused = self.run_on(self.SHAPE, "ct_reduce_q")
        self.assertIn("ct_reduce_q: jb .LBB0_1", failures)
        self.assertFalse(excused)

    # As the generic Montgomery product's rows compile (P-384's `Fp::mul`
    # and `Fn::from_mont`, out of line in `ct_p384_mul_scalar_generic`): the
    # counter spilled to the red zone at the top of the row, the register
    # used for the carries, multiplicands read from the frame by one-operand
    # `mulq`, and the counter reloaded before the step.
    MUL_ROW = [".LBB0_1:", "movq %rcx, -8(%rsp)", "movq -16(%rsp), %rax",
               "movq (%rax,%rcx,8), %r10", "movq %r10, %rax", "mulq -24(%rsp)",
               "movq %rax, %rcx", "mulq -8(%rsp)", "addq %rsi, %rcx", "setb %cl",
               "imulq -32(%rsp)", "movq -8(%rsp), %rcx", "incq %rcx", "cmpq $6, %rcx",
               "jne .LBB0_1", "retq"]

    def test_a_multiply_reads_the_frame(self):
        # One-operand `mulq` and `imulq` read their operand, even the
        # counter's own slot, and store nothing in it.
        failures, excused = self.run_on(["xorl %ecx, %ecx"] + self.MUL_ROW)
        self.assertEqual(failures, [])
        self.assertEqual(excused, collections.Counter({(self.PROBE, "counter loop"): 1}))

    def test_a_one_operand_store_into_the_slot_is_not_a_read(self):
        # The same single operand, but instructions that write it: the slot no
        # longer holds the counter, and the reload brings a value back.
        for op in ("incq", "negq", "notq", "decq", "shlq", "setb"):
            k = self.MUL_ROW.index("mulq -8(%rsp)")
            lines = (["xorl %ecx, %ecx"] + self.MUL_ROW[:k] + [f"{op} -8(%rsp)"]
                     + self.MUL_ROW[k + 1:])
            with self.subTest(op):
                failures, excused = self.run_on(lines)
                self.assertIn(f"{self.PROBE}: jne .LBB0_1", failures, op)
                self.assertFalse(excused.get((self.PROBE, "counter loop")), (op, excused))
        self.assertFalse(audit._writes_slot("mulq", ["-8(%rsp)"], -8))
        self.assertFalse(audit._writes_slot("imulq", ["-8(%rsp)"], -8))
        self.assertTrue(audit._writes_slot("incq", ["-8(%rsp)"], -8))

    def test_a_real_store_into_the_slot_is_still_rejected(self):
        # The multiplies stay, reading the frame; a move into the counter's
        # slot, whole or a byte of it, still takes the counter away.
        for store in ("movq %rax, -8(%rsp)", "movl %eax, -8(%rsp)",
                      "movb %al, -4(%rsp)", "movdqu %xmm0, -16(%rsp)"):
            k = self.MUL_ROW.index("addq %rsi, %rcx")
            lines = (["xorl %ecx, %ecx"] + self.MUL_ROW[:k] + [store]
                     + self.MUL_ROW[k:])
            with self.subTest(store):
                failures, excused = self.run_on(lines)
                self.assertIn(f"{self.PROBE}: jne .LBB0_1", failures, store)
                self.assertFalse(excused.get((self.PROBE, "counter loop")), (store, excused))
        self.assertTrue(audit._writes_slot("movq", ["%rax", "-8(%rsp)"], -8))
        self.assertTrue(audit._writes_slot("movb", ["%al", "-4(%rsp)"], -8))
        self.assertFalse(audit._writes_slot("movq", ["%rax", "-16(%rsp)"], -8))

    # As SHA-512's two-block kernel's second loop compiles: the offset stored
    # to its slot before the loop and its register reused at once, reloaded
    # into a free register for each address (and once stored back from it),
    # then reloaded, stepped, stored and compared at the bottom. No register
    # holds it on entry; the slot does.
    SLOT_FIRST = ["movl $248, %eax", "movq %rax, 8(%rsp)", "movq %rdi, %rax", ".LBB0_1:",
                  "rorxq $14, %r14, %rax", "movq 8(%rsp), %r11",
                  "addq -104(%rsp,%r11), %rcx", "movq %r11, 8(%rsp)", "movq 8(%rsp), %rbx",
                  "addq 32(%rsp,%rbx), %r12", "movq 8(%rsp), %rax", "addq $256, %rax",
                  "movq %rax, 8(%rsp)", "cmpq $1528, %rax", "jne .LBB0_1", "retq"]

    def slot_variant(self, old, new):
        k = self.SLOT_FIRST.index(old)
        return self.SLOT_FIRST[:k] + new + self.SLOT_FIRST[k + 1:]

    def test_a_counter_held_only_in_its_slot_passes(self):
        failures, excused = self.run_on(self.SLOT_FIRST)
        self.assertEqual(failures, [])
        self.assertEqual(excused, collections.Counter({(self.PROBE, "counter loop"): 1}))

    def test_a_slot_that_takes_a_value_is_not(self):
        cases = {
            "a value stored back in its place": self.slot_variant(
                "movq %r11, 8(%rsp)", ["movq %rbx, 8(%rsp)"]),
            "the stored-back register changed first": self.slot_variant(
                "movq %r11, 8(%rsp)", ["addq %rcx, %r11", "movq %r11, 8(%rsp)"]),
            "the stored-back register loaded from elsewhere": self.slot_variant(
                "movq 8(%rsp), %r11", ["movq 16(%rsp), %r11"]),
            "the slot overwritten before the reload": self.slot_variant(
                "movq 8(%rsp), %rax", ["movq %rcx, 8(%rsp)", "movq 8(%rsp), %rax"]),
            # Compared while it held the counter, but a value carried round
            # the back edge in the slot.
            "a value stored over the slot after the compare": self.slot_variant(
                "jne .LBB0_1", ["movq %rcx, 8(%rsp)", "jne .LBB0_1"]),
            "the counter not reloaded before the step": self.slot_variant(
                "movq 8(%rsp), %rax", []),
            "reloaded half": self.slot_variant(
                "movq 8(%rsp), %rax", ["movl 8(%rsp), %eax"]),
        }
        for name, lines in cases.items():
            with self.subTest(name):
                failures, excused = self.run_on(lines)
                self.assertIn(f"{self.PROBE}: jne .LBB0_1", failures, name)
                self.assertFalse(excused.get((self.PROBE, "counter loop")), (name, excused))

    # Where the slot's counter comes from, and what may reach the slot. Each
    # of these refuses the slot-first loop above; see "Where a counter starts".
    def test_a_slot_started_from_a_loaded_value_is_not(self):
        failures, _ = self.run_on(self.slot_variant("movl $248, %eax", ["movzbl (%rsi), %eax"]))
        self.assertIn(f"{self.PROBE}: jne .LBB0_1", failures)

    # A function in the file that stores through its first argument.
    WRITER = ("\t.type _RNv4test6writer,@function\n_RNv4test6writer:\n"
              "\tmovq %rax, (%rdi)\n\tretq\n\t.size _RNv4test6writer, .-_RNv4test6writer\n")
    # One that stores its first argument, the address, where a later call
    # could find it.
    KEEPER = ("\t.type _RNv4test6keeper,@function\n_RNv4test6keeper:\n"
              "\tmovq %rdi, (%rsi)\n\tretq\n\t.size _RNv4test6keeper, .-_RNv4test6keeper\n")

    def run_with_writer(self, lines):
        body = "".join(line + "\n" if line.endswith(":") else f"\t{line}\n" for line in lines)
        asm = (assembly("retq") + f"\n{self.PROBE}:\n{body}\t.size {self.PROBE}, .-{self.PROBE}\n"
               + "\n" + self.HELPER + "\n" + self.WRITER + "\n" + self.KEEPER)
        excused = collections.Counter()
        failures = audit.inspect(asm, self.X86, excused, only=[self.PROBE])
        return failures + audit.over_ceiling(self.X86, excused), excused

    def slot_cases(self):
        """Ways a value other than the constant could reach the slot-first
        loop's slot, or its start: each must refuse the loop."""
        v = self.slot_variant
        return {
            "started from a loaded value": v("movl $248, %eax", ["movzbl (%rsi), %eax"]),
            "started from an argument": v("movl $248, %eax", ["movq %rdx, %rax"]),
            "started from a register the caller left": v("movl $248, %eax", ["movq %rbx, %rax"]),
            "started from a loaded value on one path": v(
                "movl $248, %eax", ["movl $248, %eax", "testq %rcx, %rcx", "je .LBB0_9",
                                    "movzbl (%rsi), %eax", ".LBB0_9:"]),
            "stored over after the start": v(
                "movq %rdi, %rax", ["movq %rcx, 8(%rsp)", "movq %rdi, %rax"]),
            "exchanged with a register in the loop": v(
                "movq %r11, 8(%rsp)", ["xchgq 8(%rsp), %rcx"]),
            "exchanged with a register before the loop": v(
                "movq %rdi, %rax", ["xchgq %rcx, 8(%rsp)", "movq %rdi, %rax"]),
            # The slot's address taken and handed to a call that may store
            # through it: one outside the file, or one in it that does.
            "its address passed to a call outside the file": v(
                "movq %rdi, %rax", ["leaq 8(%rsp), %rdi", "callq elsewhere", "movq %rdi, %rax"]),
            "its address passed to a function that stores through it": v(
                "movq %rdi, %rax", ["leaq 8(%rsp), %rdi", "callq _RNv4test6writer",
                                    "movq %rdi, %rax"]),
            "its address passed to a function that keeps it": v(
                "movq %rdi, %rax", ["leaq 8(%rsp), %rdi", "callq _RNv4test6keeper",
                                    "movq %rdi, %rax"]),
            "an address below it passed to a call outside the file": v(
                "movq %rdi, %rax", ["movq %rsp, %rdi", "callq elsewhere", "movq %rdi, %rax"]),
            "an address below it, stored through where the slot is": v(
                "movq %rdi, %rax", ["leaq -8(%rsp), %rdi", "addq $16, %rdi",
                                    "callq _RNv4test6writer", "movq %rdi, %rax"]),
            "its address stored to memory": v(
                "movq %rdi, %rax", ["leaq 8(%rsp), %rax", "movq %rax, (%rdi)", "movq %rdi, %rax"]),
            "its address taken after the loop": self.SLOT_FIRST[:-1] + [
                "leaq 8(%rsp), %rdi", "callq elsewhere", "retq"],
            # Stores that name the slot through another register.
            "stored through a copy of rsp in the loop": v(
                "movq %r11, 8(%rsp)", ["movq %rsp, %r9", "movq %rcx, 8(%r9)"]),
            "stored through a copy of rsp before the loop": v(
                "movq %rdi, %rax", ["movq %rsp, %r9", "movq %rcx, 8(%r9)", "movq %rdi, %rax"]),
            "stored through an address below it": v(
                "movq %r11, 8(%rsp)", ["leaq -16(%rsp), %r9", "movq %rcx, 24(%r9)"]),
            "stored at an index from rsp in the loop": v(
                "movq %r11, 8(%rsp)", ["movq %rcx, (%rsp,%rdx)"]),
            "stored at an index from rsp before the loop": v(
                "movq %rdi, %rax", ["movq %rcx, (%rsp,%rdx)", "movq %rdi, %rax"]),
            "stored at a negative index": v(
                "movq %r11, 8(%rsp)", ["movq $-8, %r9", "movq %rcx, 16(%rsp,%r9)"]),
        }

    def test_nothing_else_may_reach_the_slot_or_start_it(self):
        for name, lines in self.slot_cases().items():
            with self.subTest(name):
                failures, excused = self.run_with_writer(lines)
                self.assertIn(f"{self.PROBE}: jne .LBB0_1", failures, name)
                self.assertFalse(excused.get((self.PROBE, "counter loop")), (name, excused))

    def test_what_cannot_reach_the_slot_is_not_counted(self):
        # The same loop, passing: what the frame dataflow places away from
        # the slot, as the real kernels have it.
        v = self.slot_variant
        cases = {
            # The frame pointer: a copy of rsp that never escapes nor is
            # stored through, the epilogue restoring rsp from it.
            "a frame pointer": ["pushq %rbp", "movq %rsp, %rbp"] + self.SLOT_FIRST[:-1]
                               + ["movq %rbp, %rsp", "popq %rbp", "retq"],
            # Stores at an index whose value is the counter, which starts at
            # 248 and only grows: above the slot (SHA-512's first loop).
            "stored at an index above the slot": v(
                "movq %r11, 8(%rsp)", ["movq %r11, 8(%rsp)", "movq %rcx, 16(%rsp,%r11)"]),
            # An address above the slot passed to a call, and the slot's own
            # address to a function in the file that only reads through it.
            "an address above it passed to a call": v(
                "movq %rdi, %rax", ["leaq 16(%rsp), %rdi", "callq _RNv4test6writer",
                                    "movq %rdi, %rax"]),
            # The writer stores 8 bytes at what rdi points to: below the slot.
            "an address below it passed to a function storing only there": v(
                "movq %rdi, %rax", ["movq %rsp, %rdi", "callq _RNv4test6writer",
                                    "movq %rdi, %rax"]),
            "its address passed to a function that only reads": v(
                "movq %rdi, %rax", ["leaq 8(%rsp), %rdi", "callq _RNv4test6helper",
                                    "movq %rdi, %rax"]),
            "made from a constant by arithmetic": v(
                "movl $248, %eax", ["movl $31, %eax", "shlq $3, %rax"]),
        }
        for name, lines in cases.items():
            with self.subTest(name):
                failures, excused = self.run_with_writer(lines)
                self.assertEqual(failures, [], name)
                self.assertEqual(excused[(self.PROBE, "counter loop")], 1, name)

    def test_a_register_started_spill_must_start_from_a_constant(self):
        # The window's multiples (SHAPE): the register holds the counter on
        # entry, and must hold a constant there.
        cases = {
            "started from a loaded value": self.variant("movq $-1, %rax", ["movq (%rsi), %rax"]),
            "started from an argument": self.variant("movq $-1, %rax", ["movq %rdx, %rax"]),
            "exchanged in the loop": self.variant(
                "movq 8(%rsp), %rax", ["xchgq 8(%rsp), %rcx", "movq 8(%rsp), %rax"]),
            # The register holds a constant at the loop; the slot it is
            # spilled to has had its address passed out.
            "its address passed out": self.variant(
                "movq $-1, %rax", ["leaq 8(%rsp), %rdi", "callq elsewhere", "movq $-1, %rax"]),
            "stored at an unknown index": self.variant(
                "xorl %r14d, %r14d", ["movq (%rdx), %r14"]),
        }
        for name, lines in cases.items():
            with self.subTest(name):
                failures, excused = self.run_on(lines)
                self.assertIn(f"{self.PROBE}: jb .LBB0_1", failures, name)
                self.assertFalse(excused.get((self.PROBE, "counter loop")), (name, excused))

    def test_an_exchange_stores_into_either_operand(self):
        self.assertTrue(audit._writes_slot("xchgq", ["8(%rsp)", "%rcx"], 8))
        self.assertTrue(audit._writes_slot("xchgq", ["%rcx", "8(%rsp)"], 8))
        self.assertTrue(audit._writes_slot("xaddq", ["%rcx", "8(%rsp)"], 8))
        self.assertFalse(audit._writes_slot("xchgq", ["16(%rsp)", "%rcx"], 8))

    def test_a_counter_without_a_spill_is_read_as_before(self):
        # Every write a step: no slot needed, and none looked for.
        failures, excused = self.run_on(["movl $16, %ebx", ".LBB0_1:",
                                         "callq _RNv4test6helper", "decq %rbx",
                                         "jne .LBB0_1", "retq"])
        self.assertEqual(failures, [])
        self.assertEqual(excused[(self.PROBE, "counter loop")], 1)


class RenamedCounterTests(unittest.TestCase):
    """The renamed-counter-loop rule: a loop counter started public in one
    64-bit register, carried across whole 64-bit register copies and an
    optional non-escaping spill slot, stepped by a constant, and returned
    stepped to its header register on every back edge; accepted only under its
    own rule name where budgeted in X86_EXCUSE_CEILINGS."""

    X86 = "x86_64-unknown-linux-gnu"
    PROBE = "ct_hmac_sha512_one_shot_bmi2"

    HELPER = StackCopyTests.HELPER
    WRITER = SpilledCounterTests.WRITER
    KEEPER = SpilledCounterTests.KEEPER

    def run_on(self, lines, probe=PROBE):
        return StackCopyTests.run_on(self, lines, probe)

    def run_with_writer(self, lines, probe=PROBE):
        body = "".join(line + "\n" if line.endswith(":") else f"\t{line}\n" for line in lines)
        if probe in audit.SYMBOLS:
            asm = assembly("retq").replace(f"{probe}:\n\tretq\n", f"{probe}:\n{body}")
        else:
            asm = assembly("retq") + f"\n{probe}:\n{body}\t.size {probe}, .-{probe}\n"
        asm += "\n" + self.HELPER + "\n" + self.WRITER + "\n" + self.KEEPER
        excused = collections.Counter()
        failures = audit.inspect(asm, self.X86, excused, only=[probe])
        return failures + audit.over_ceiling(self.X86, excused), excused

    # As `hmac_outer_bmi2`'s second loop compiles: the byte offset starts at
    # 248 in %r15, passes through whole 64-bit register copies into a stack
    # slot, reloads across register copies into %rcx for the step and compare,
    # and returns stepped to %r15 on the back edge.
    SHAPE = [
        "movl $248, %r15d",
        ".LBB0_1:",
        "movq %r15, %r14",
        "movq %r14, %rbp",
        "movq %rbp, %r10",
        "movq %r10, -24(%rsp)",
        "movq (%rsi), %r15",
        "movq (%rsi), %r14",
        "movq (%rsi), %rbp",
        "movq (%rsi), %r10",
        "movq (%rsi), %rcx",
        "movq -24(%rsp), %r14",
        "movq %r14, %r12",
        "movq %r12, %r15",
        "movq %r15, %rcx",
        "addq $256, %rcx",
        "movq %rcx, %r15",
        "cmpq $1528, %rcx",
        "jne .LBB0_1",
        "retq",
    ]

    def variant(self, old, new):
        k = self.SHAPE.index(old)
        return self.SHAPE[:k] + new + self.SHAPE[k + 1:]

    def test_the_real_shape_passes(self):
        failures, excused = self.run_on(self.SHAPE)
        self.assertEqual(failures, [])
        self.assertEqual(
            excused,
            collections.Counter({(self.PROBE, "renamed counter loop"): 1}),
        )

    def test_register_only_rename_without_spill_passes(self):
        lines = [
            "xorl %r15d, %r15d",
            ".LBB0_1:",
            "movq %r15, %rcx",
            "movq (%rsi), %r15",
            "addq $16, %rcx",
            "movq %rcx, %r15",
            "cmpq $64, %rcx",
            "jne .LBB0_1",
            "retq",
        ]
        failures, excused = self.run_on(lines)
        self.assertEqual(failures, [])
        self.assertEqual(
            excused,
            collections.Counter({(self.PROBE, "renamed counter loop"): 1}),
        )

    def test_scoping_and_ceiling_are_enforced(self):
        # A probe not listed in X86_EXCUSE_CEILINGS excuses nothing.
        failures, excused = self.run_on(self.SHAPE, "ct_reduce_q")
        self.assertIn("ct_reduce_q: jne .LBB0_1", failures)
        self.assertFalse(excused)
        self.assertNotIn("ct_reduce_q", audit.X86_EXCUSE_CEILINGS)

        # A probe that budgets only "counter loop" refuses a branch that
        # needs "renamed counter loop" outright.
        other = "ct_sha512_digest_bmi2"
        self.assertNotIn("renamed counter loop", audit.X86_EXCUSE_CEILINGS[other])
        failures, excused = self.run_on(self.SHAPE, other)
        self.assertEqual(failures, [f"{other}: jne .LBB0_1"])
        self.assertFalse(excused)

        # The budgeted ceiling is 1; a second renamed counter loop fails.
        self.assertEqual(audit.X86_EXCUSE_CEILINGS[self.PROBE]["renamed counter loop"], 1)
        second = [line.replace(".LBB0_1", ".LBB0_2") for line in self.SHAPE]
        failures, excused = self.run_on(self.SHAPE[:-1] + second)
        self.assertEqual(excused[(self.PROBE, "renamed counter loop")], 2)
        self.assertEqual(len(failures), 1)
        self.assertIn("more than the 1", failures[0])

    def test_non_public_starts_are_rejected(self):
        cases = {
            "started from a loaded value": self.variant(
                "movl $248, %r15d", ["movq (%rsi), %r15"]),
            "started from an argument register": self.variant(
                "movl $248, %r15d", ["movq %rdi, %r15"]),
            "started from a caller register": self.variant(
                "movl $248, %r15d", ["movq %rbx, %r15"]),
            "started from a loaded value on one entry path": self.variant(
                "movl $248, %r15d",
                ["movl $248, %r15d", "testq %rax, %rax", "je .LBB0_9",
                 "movq (%rsi), %r15", ".LBB0_9:"]),
        }
        for name, lines in cases.items():
            with self.subTest(name):
                failures, excused = self.run_on(lines)
                self.assertIn(f"{self.PROBE}: jne .LBB0_1", failures, name)
                self.assertFalse(excused.get((self.PROBE, "renamed counter loop")), (name, excused))
                self.assertFalse(excused.get((self.PROBE, "counter loop")), (name, excused))

    def test_unstepped_or_corrupted_back_edges_are_rejected(self):
        cases = {
            "never stepped": self.variant("addq $256, %rcx", []),
            "unstepped copy returned to header register": self.variant(
                "movq %rcx, %r15", ["movq %r14, %r15"]),
            "unstepped on one internal branch": self.variant(
                "addq $256, %rcx",
                ["testq %rax, %rax", "je .LBB0_2", "addq $256, %rcx", ".LBB0_2:"]),
            "secret moved into header register after compare": self.variant(
                "jne .LBB0_1", ["movq (%rsi), %r15", "jne .LBB0_1"]),
            "stepped by a non-constant register": self.variant(
                "addq $256, %rcx", ["addq %rax, %rcx"]),
        }
        for name, lines in cases.items():
            with self.subTest(name):
                failures, excused = self.run_on(lines)
                self.assertIn(f"{self.PROBE}: jne .LBB0_1", failures, name)
                self.assertFalse(excused.get((self.PROBE, "renamed counter loop")), (name, excused))
                self.assertFalse(excused.get((self.PROBE, "counter loop")), (name, excused))

    def test_slot_overwrites_and_escapes_are_rejected(self):
        v = self.variant
        cases = {
            "slot overwritten by non-counter register": v(
                "movq -24(%rsp), %r14", ["movq %rax, -24(%rsp)", "movq -24(%rsp), %r14"]),
            "slot partly overwritten": v(
                "movq -24(%rsp), %r14", ["movb %al, -20(%rsp)", "movq -24(%rsp), %r14"]),
            "slot overwritten through a copy of rsp": v(
                "movq -24(%rsp), %r14",
                ["movq %rsp, %r9", "movq %rax, -24(%r9)", "movq -24(%rsp), %r14"]),
            "slot exchanged with a register": v(
                "movq -24(%rsp), %r14", ["xchgq %rax, -24(%rsp)", "movq -24(%rsp), %r14"]),
            "reloaded from another slot": v(
                "movq -24(%rsp), %r14", ["movq -32(%rsp), %r14"]),
            "slot address passed to an external call": v(
                "movl $248, %r15d",
                ["leaq -24(%rsp), %rdi", "callq elsewhere", "movl $248, %r15d"]),
            "slot address passed to a function that writes through it in the loop": v(
                "movq -24(%rsp), %r14",
                ["leaq -24(%rsp), %rdi", "callq _RNv4test6writer", "movq -24(%rsp), %r14"]),
            "slot address passed to a function that keeps it": v(
                "movl $248, %r15d",
                ["leaq -24(%rsp), %rdi", "callq _RNv4test6keeper", "movl $248, %r15d"]),
            "slot address stored to memory": v(
                "movl $248, %r15d",
                ["leaq -24(%rsp), %rax", "movq %rax, (%rdi)", "movl $248, %r15d"]),
        }
        for name, lines in cases.items():
            with self.subTest(name):
                failures, excused = self.run_with_writer(lines)
                self.assertIn(f"{self.PROBE}: jne .LBB0_1", failures, name)
                self.assertFalse(excused.get((self.PROBE, "renamed counter loop")), (name, excused))
                self.assertFalse(excused.get((self.PROBE, "counter loop")), (name, excused))

    def test_broken_copy_chains_and_non_counter_flags_are_rejected(self):
        v = self.variant
        cases = {
            "32-bit register copy breaks 64-bit chain": v(
                "movq %r15, %r14", ["movl %r15d, %r14d"]),
            "32-bit spill breaks 64-bit chain": v(
                "movq %r10, -24(%rsp)", ["movl %r10d, -24(%rsp)"]),
            "32-bit reload breaks 64-bit chain": v(
                "movq -24(%rsp), %r14", ["movl -24(%rsp), %r14d"]),
            "partial-width write clobbers copy register": v(
                "movq %r12, %r15", ["movb %al, %r12b", "movq %r12, %r15"]),
            "clobber breaks copy chain before back edge": v(
                "movq %r12, %r15", ["movq (%rsi), %r12", "movq %r12, %r15"]),
            "cmov injects secret into stepped register": v(
                "addq $256, %rcx", ["cmovneq (%rsi), %rcx", "addq $256, %rcx"]),
            "stack pointer adjusted inside loop": v(
                "movq (%rsi), %rbp", ["pushq %rbx", "movq (%rsi), %rbp", "popq %rbx"]),
            "branch reads non-counter compare flags": v(
                "cmpq $1528, %rcx", ["cmpq $1528, %rax"]),
            "branch compares counter against secret register": v(
                "cmpq $1528, %rcx", ["cmpq %rax, %rcx"]),
            "non-counter flag setter inserted before branch": v(
                "jne .LBB0_1", ["testq %rax, %rax", "jne .LBB0_1"]),
            "compare runs while register still holds secret": v(
                "cmpq $1528, %rcx",
                ["movq %rcx, %r15", "movq (%rsi), %rcx", "cmpq $1528, %rcx"]),
        }
        for name, lines in cases.items():
            with self.subTest(name):
                failures, excused = self.run_on(lines)
                self.assertIn(f"{self.PROBE}: jne .LBB0_1", failures, name)
                self.assertFalse(excused.get((self.PROBE, "renamed counter loop")), (name, excused))
                self.assertFalse(excused.get((self.PROBE, "counter loop")), (name, excused))


class CounterStartTests(unittest.TestCase):
    """The counter rule on x86-64 requires the counter's value on every edge
    into the loop, and the register a counter is compared with, to be public:
    made in registers from constants, or from a probe parameter named in
    X86_PUBLIC_ARGUMENTS, or, in a function the probe calls, from what every
    call reaching it passes."""

    X86 = "x86_64-unknown-linux-gnu"
    ADX = "ct_rsa_adx_mont_mul_2048"
    POW = "ct_rsa_ifma_pow_1024"   # rcx, `exp_bits`, named public

    def run_on(self, lines, probe=ADX, helper=None):
        failures, excused = X86LoopTests.run_on(self, lines, probe) if helper is None else \
            self.run_with(lines, probe, helper)
        return failures, excused

    def run_with(self, lines, probe, helper):
        def text(ls):
            return "".join(line + "\n" if line.endswith(":") else f"\t{line}\n" for line in ls)
        asm = assembly("retq").replace(f"{probe}:\n\tretq\n", f"{probe}:\n{text(lines)}")
        asm += ("\n\t.type _RNv4test6helper,@function\n_RNv4test6helper:\n" + text(helper)
                + "\t.size _RNv4test6helper, .-_RNv4test6helper\n")
        excused = collections.Counter()
        failures = audit.inspect(asm, self.X86, excused)
        return failures + audit.over_ceiling(self.X86, excused), excused

    LOOP = [".LBB0_1:", "addq (%rsi,%rcx,8), %rax", "decq %r9", "jne .LBB0_1", "retq"]

    def refused(self, cases, probe=ADX, branch="jne .LBB0_1", helper=None):
        for name, lines in cases.items():
            with self.subTest(name):
                failures, excused = self.run_on(lines, probe, helper)
                where = probe if helper is not self.HELPER_LOOP else f"{probe} -> _RNv4test6helper"
                self.assertIn(f"{where}: {branch}", failures, name)
                self.assertFalse(excused.get((probe, "counter loop")), (name, excused))

    def passed(self, cases, probe=ADX, helper=None, count=1):
        for name, lines in cases.items():
            with self.subTest(name):
                failures, excused = self.run_on(lines, probe, helper)
                self.assertEqual(failures, [], name)
                self.assertEqual(excused[(probe, "counter loop")], count, name)

    def test_a_counter_from_a_constant_passes(self):
        self.passed({
            "an immediate": ["movl $32, %r9d"] + self.LOOP,
            "zeroed, stepped up": ["xorl %r9d, %r9d", "addq $32, %r9"] + self.LOOP,
            "copied": ["movl $32, %r8d", "movq %r8, %r9"] + self.LOOP,
            "arithmetic on constants": ["movl $4, %r9d", "shlq $3, %r9"] + self.LOOP,
            # Flags from constants: a `cmov` between two constants on them.
            "chosen on public flags": ["movl $32, %r9d", "movl $16, %r8d", "cmpq $7, %r9",
                                       "cmovbq %r8, %r9"] + self.LOOP,
        })

    def test_a_counter_from_anything_else_is_not(self):
        cases = {
            "loaded": ["movzbl (%rsi), %r9d"] + self.LOOP,
            "loaded, then stepped": ["movq (%rsi), %r9", "addq $32, %r9"] + self.LOOP,
            "a constant plus a loaded value": ["movl $32, %r9d", "addq (%rsi), %r9"] + self.LOOP,
            "an argument not named public": ["movq %rdx, %r9"] + self.LOOP,
            "never written: the caller's": list(self.LOOP),
            "a register the caller left": ["movq %rbx, %r9"] + self.LOOP,
            "loaded on one path": ["movl $32, %r9d", "testq %rcx, %rcx", "je .LBB0_1",
                                   "movzbl (%rsi), %r9d"] + self.LOOP,
            "chosen on flags from memory": ["movl $32, %r9d", "movl $16, %r8d",
                                            "cmpq (%rsi), %rax", "cmovbq %r8, %r9"] + self.LOOP,
            "set from flags from memory": ["xorl %r9d, %r9d", "cmpq (%rsi), %rax",
                                           "setb %r9b"] + self.LOOP,
            "from a vector register": ["vmovq %xmm0, %r9"] + self.LOOP,
        }
        self.refused(cases)
        # A call's result, in a probe whose ceiling has room for the call.
        self.refused({"a call's result": ["callq _RNv4test6helper", "movq %rax, %r9"]
                      + self.LOOP}, helper=["retq"])
        self.refused({"jrcxz on a loaded rcx": [
            "movq (%rsi), %rcx", ".Ltmp0:", "addq (%rdi), %rax", "leaq 4(%rcx), %rcx",
            "jrcxz .Ltmp1", "jmp .Ltmp0", ".Ltmp1:", "retq"]}, branch="jrcxz .Ltmp1")

    # The bound: `cmp r1, r2` with one the counter, the other fixed.
    BOUND = ["xorl %eax, %eax", ".LBB0_1:", "addq (%rsi,%rax,8), %rcx", "incq %rax",
             "cmpq %rdx, %rax", "jne .LBB0_1", "retq"]

    def test_a_bound_from_a_constant_passes(self):
        self.passed({"an immediate": ["movl $32, %edx"] + self.BOUND,
                     "arithmetic on constants": ["movl $8, %edx", "shlq $2, %rdx"] + self.BOUND})

    def test_a_bound_from_anything_else_is_not(self):
        self.refused({
            "loaded before the loop": ["movq (%rsi), %rdx"] + self.BOUND,
            "an argument not named public": list(self.BOUND),
            "loaded on one path": ["movl $32, %edx", "testq %rcx, %rcx", "je .LBB0_1",
                                   "movq (%rsi), %rdx"] + self.BOUND,
        })

    # The named parameter: `exp_bits` in rcx, as the IFMA exponentiation's
    # window count is made from it -- spilled, reloaded, clamped with `cmov`.
    def test_a_named_parameter_is_public(self):
        clamp = ["movq %rcx, 32(%rsp)", "callq _RNv4test6helper", "movq 32(%rsp), %rax",
                 "cmpq $4096, %rax", "movl $4096, %ecx", "cmovbq %rax, %rcx", "movq %rcx, %r9",
                 "shrq $2, %r9"]
        self.passed({"the register itself": ["movq %rcx, %r9"] + self.LOOP,
                     "spilled, reloaded and clamped": clamp + self.LOOP},
                    probe=self.POW, helper=["retq"])

    def test_but_not_once_redefined_from_memory(self):
        self.refused({
            "loaded through": ["movq (%rcx), %rcx", "movq %rcx, %r9"] + self.LOOP,
            "another parameter": ["movq %rdx, %r9"] + self.LOOP,
            "its spill slot stored over": [
                "movq %rcx, 32(%rsp)", "movq (%rsi), %rax", "movq %rax, 32(%rsp)",
                "movq 32(%rsp), %r9"] + self.LOOP,
            # The spill slot's address stored where a call may find it.
            "its spill slot's address stored": [
                "movq %rcx, 32(%rsp)", "leaq 32(%rsp), %rax", "movq %rax, (%rdi)",
                "callq _RNv4test6helper", "movq 32(%rsp), %r9"] + self.LOOP,
        }, probe=self.POW, helper=["retq"])
        self.assertEqual(audit.X86_PUBLIC_ARGUMENTS[self.POW], ("c",))

    # The named parameter spilled, then a counted loop storing through a
    # pointer stepped with its counter, before the reload: as the 2048-bit
    # exponentiation converts its base to radix 2^52 into the context below
    # `exp_bits`' slot. 39 stores of 8 bytes from 8(%rsp) end at 320.
    def counted(self, start="xorl %edx, %edx", bound="$2028", extra=()):
        return (["movq %rcx, 704(%rsp)", "leaq 8(%rsp), %rax", start, ".LBB0_7:",
                 "movq %rsi, (%rax)", "addq $8, %rax", *extra, "addq $52, %rdx",
                 f"cmpq {bound}, %rdx", "jne .LBB0_7", "movq 704(%rsp), %r9"] + self.LOOP)

    def test_a_counted_loop_stores_only_as_far_as_it_counts(self):
        self.passed({"39 words": self.counted(),
                     "counted down by its step's flags": [
                         "movq %rcx, 704(%rsp)", "leaq 8(%rsp), %rax", "movl $39, %edx",
                         ".LBB0_7:", "movq %rsi, (%rax)", "addq $8, %rax", "decq %rdx",
                         "jne .LBB0_7", "movq 704(%rsp), %r9"] + self.LOOP},
                    probe=self.POW, count=2)

    def test_a_loop_not_shown_to_stop_short_of_the_slot_reaches_it(self):
        cases = {
            "counting far enough": self.counted(bound="$5200"),
            "never meeting its bound": self.counted(bound="$2030"),
            "from a loaded start": self.counted(start="movq (%rdi), %rdx"),
            "the pointer stepped twice": self.counted(extra=["addq $8, %rax"]),
            "the pointer also loaded": self.counted(extra=["cmovneq (%rdi), %rax"]),
        }
        for name, lines in cases.items():
            with self.subTest(name):
                failures, _ = self.run_on(lines, self.POW)
                self.assertIn(f"{self.POW}: jne .LBB0_1", failures, name)

    # A function the probe calls: its arguments are what the calls pass.
    HELPER_LOOP = ["movq %rsi, %r9", ".LBB9_1:", "addq (%rdi), %rax", "decq %r9",
                   "jne .LBB9_1", "retq"]

    def test_a_callee_argument_is_what_every_call_passes(self):
        self.passed({
            "a constant": ["movl $32, %esi", "callq _RNv4test6helper", "retq"],
            "a constant at each call": ["movl $32, %esi", "callq _RNv4test6helper",
                                        "movl $48, %esi", "callq _RNv4test6helper", "retq"],
        }, helper=self.HELPER_LOOP)
        self.refused({
            "a loaded value": ["movzbl (%rdx), %esi", "callq _RNv4test6helper", "retq"],
            "a loaded value at the first call of two": [
                "movzbl (%rdx), %esi", "callq _RNv4test6helper", "movl $32, %esi",
                "callq _RNv4test6helper", "retq"],
            "a loaded value at one call of two": [
                "movl $32, %esi", "callq _RNv4test6helper", "movzbl (%rdx), %esi",
                "callq _RNv4test6helper", "retq"],
            "the probe's own argument, not named": ["callq _RNv4test6helper", "retq"],
        }, branch="jne .LBB9_1", helper=self.HELPER_LOOP)

    # A parameter passed on the stack, as `ct_rsa_ifma_pow2_1024`'s `exp_bits`,
    # its seventh: the probe tail-jumps to `pow2_fixed`, which finds it at
    # 8(%rsp) on entry, past its own frame, after an address in that frame
    # escapes (`black_box(&mut w[0].exp)`, stored to a slot), and reads it
    # there, clamps it with `cmov`, and counts its window loop from it.
    POW2 = "ct_rsa_ifma_pow2_1024"   # 8(%rsp), `exp_bits`, named public

    def pow2(self, read="movq 80(%rsp), %rcx", before=(), loop=None):
        return ["pushq %rbx", "subq $64, %rsp", "leaq 32(%rsp), %rax", "movq %rax, 8(%rsp)",
                *before, read, "cmpq $4096, %rcx", "movl $4096, %r9d", "cmovbq %rcx, %r9",
                "shrq $2, %r9", *(loop or [".LBB9_1:", "addq (%rdi), %rax", "decq %r9",
                                           "jne .LBB9_1"]),
                "addq $64, %rsp", "popq %rbx", "retq"]

    def run_pow2(self, helper, probe=POW2, lines=("jmp _RNv4test6helper",)):
        return self.run_with(list(lines), probe, helper)

    # The probe passing its stack parameter on by a call instead: its 0(%rsp)
    # at the call is the callee's 8(%rsp).
    def by_call(self, value="movq 8(%rsp), %rax"):
        return [value, "subq $24, %rsp", "movq %rax, (%rsp)", "callq _RNv4test6helper",
                "addq $24, %rsp", "retq"]

    def test_a_named_stack_parameter_is_public(self):
        cases = {
            "through a tail jump, past an escaped frame address": ("jmp _RNv4test6helper",),
            "passed on by a call": self.by_call(),
        }
        for name, lines in cases.items():
            with self.subTest(name):
                failures, excused = self.run_pow2(self.pow2(), lines=lines)
                self.assertEqual(failures, [], name)
                self.assertEqual(excused[(self.POW2, "counter loop")], 1, name)
        self.assertEqual(audit.X86_PUBLIC_ARGUMENTS.get(self.POW2), ("8(%rsp)",))

    def test_but_not_unnamed_or_redefined(self):
        where = f"{self.POW2} -> _RNv4test6helper: jne .LBB9_1"
        # The same shape with the parameter not named.
        with mock.patch.dict(audit.X86_PUBLIC_ARGUMENTS):
            audit.X86_PUBLIC_ARGUMENTS.pop(self.POW2, None)
            failures, excused = self.run_pow2(self.pow2())
            self.assertIn(where, failures)
            self.assertFalse(excused.get((self.POW2, "counter loop")))
        # Named for one probe, not another: the ADX product's ceiling has room.
        failures, _ = self.run_pow2(self.pow2(), probe=self.ADX)
        self.assertIn(f"{self.ADX} -> _RNv4test6helper: jne .LBB9_1", failures)
        cases = {
            "the next stack argument, not named": self.pow2(read="movq 88(%rsp), %rcx"),
            "the return address": self.pow2(read="movq 72(%rsp), %rcx"),
            "stored over first": self.pow2(before=["movq (%rsi), %rdx", "movq %rdx, 80(%rsp)"]),
            "its own address escaping": self.pow2(before=["leaq 80(%rsp), %rdx",
                                                          "movq %rdx, (%rsi)"]),
            # An address in the frame not placed may be any of it, and above.
            "an unplaced frame address escaping": self.pow2(before=[
                "leaq 32(%rsp,%rdx,8), %rdx", "movq %rdx, (%rsi)"]),
            "the stack realigned": self.pow2(before=[
                "andq $-64, %rsp"]),
        }
        for name, helper in cases.items():
            with self.subTest(name):
                failures, excused = self.run_pow2(helper)
                self.assertIn(where, failures, name)
                self.assertFalse(excused.get((self.POW2, "counter loop")), name)
        # A call that passes on the stack something it loaded, or the
        # parameter one slot higher than the callee reads it, or passes the
        # slot's address too, through which the callee could write it.
        for name, lines in {"loaded": self.by_call("movq (%rsi), %rax"),
                            "one slot off": ["movq 8(%rsp), %rax", "subq $24, %rsp",
                                             "movq %rax, 8(%rsp)", "callq _RNv4test6helper",
                                             "addq $24, %rsp", "retq"],
                            "its address passed too": ["movq 8(%rsp), %rax", "subq $24, %rsp",
                                                       "movq %rax, (%rsp)", "movq %rsp, %rdi",
                                                       "callq _RNv4test6helper",
                                                       "addq $24, %rsp", "retq"]}.items():
            with self.subTest(name):
                failures, _ = self.run_pow2(self.pow2(), lines=lines)
                self.assertIn(where, failures, name)


class Aarch64LoopTests(unittest.TestCase):
    """On aarch64 a loop over a counter is excused, in the probes listed in
    AARCH64_EXCUSE_CEILINGS and up to their ceilings, and nothing that only
    looks like one is."""

    A64 = "aarch64-unknown-linux-gnu"
    ONE = "ct_ghash_pmull_absorb8"    # ceiling: one counter loop
    TWO = "ct_sha512_armv8_compress"  # ceiling: two

    def run_on(self, lines, probe=None, extra=""):
        probe = probe or self.TWO
        body = "".join(line + "\n" if line.endswith(":") else f"\t{line}\n" for line in lines)
        asm = assembly("ret").replace(f"{probe}:\n\tret\n", f"{probe}:\n{body}")
        self.assertIn(body, asm)
        asm += extra
        excused = collections.Counter()
        failures = audit.inspect(asm, self.A64, excused)
        return failures + audit.over_ceiling(self.A64, excused), excused

    # As the compiler emitted them for the probes (docs/CONSTANT_TIME.md).
    SUBS = ["mov w11, #384", ".LBB0_1:", "ldp q8, q11, [x10, #-64]", "subs x11, x11, #128",
            "rbit v15.16b, v8.16b", "ldp q9, q1, [x10], #128", "pmull2 v1.1q, v10.2d, v16.2d",
            "eor v31.16b, v0.16b, v1.16b", "b.ne .LBB0_1", "ret"]
    CMP = ["mov x8, xzr", ".LBB0_1:", "add x9, x1, x8", "ldp q0, q1, [x9]",
           "add x8, x8, #64", "rev32 v0.16b, v0.16b", "cmp x8, #256",
           "sha256h q2, q3, v0.4s", "b.ne .LBB0_1", "ret"]
    CBNZ = ["mov x9, #8", ".LBB0_1:", "ldr q0, [x1], #16", "aese v0.16b, v1.16b",
            "str q0, [x2], #16", "sub x9, x9, #1", "cbnz x9, .LBB0_1", "ret"]

    def test_the_counter_shapes_are_excused(self):
        cases = {
            "subs/b.ne": self.SUBS,
            "cmp counter, imm": self.CMP,
            "cbnz countdown": self.CBNZ,
            "cmp counter, fixed register": [
                "add x12, x1, #256", ".LBB0_1:", "ldr q0, [x1]", "add x1, x1, #16",
                "cmp x1, x12", "b.ne .LBB0_1", "ret"],
            "nested, as SHA-512's": [
                "mov w8, #256", ".LBB0_1:", "mov w11, #4", ".LBB0_2:", "subs x11, x11, #1",
                "sha512h q0, q1, v2.2d", "b.ne .LBB0_2", "subs x8, x8, #128",
                "add x1, x1, #128", "b.ne .LBB0_1", "ret"],
            "neon tbl and usubw/usubw2 in a counter loop": [
                "mov x8, xzr", ".LBB0_1:",
                "tbl v2.16b, { v16.16b, v17.16b }, v0.16b",
                "usubw v26.4s, v7.4s, v21.4h",
                "usubw2 v1.4s, v7.4s, v5.8h",
                "add x8, x8, #16", "cmp x8, #128", "b.ne .LBB0_1", "ret"],
        }
        for name, lines in cases.items():
            with self.subTest(name):
                failures, excused = self.run_on(lines)
                self.assertEqual(failures, [])
                self.assertEqual(sum(excused.values()), 2 if name.startswith("nested") else 1)

    def test_a_branch_on_anything_but_a_counter_is_not(self):
        cases = {
            "b.eq on a loaded value": [
                ".LBB0_1:", "ldr x0, [x1], #8", "subs x9, x9, #1", "cmp x0, #0",
                "b.eq .LBB0_1", "ret"],
            "flags from a load-fed subs": [
                ".LBB0_1:", "ldr x0, [x1]", "subs x0, x0, x2", "b.ne .LBB0_1", "ret"],
            "tbz on a data bit": [
                ".LBB0_1:", "ldr x0, [x1], #8", "sub x9, x9, #1", "tbz x0, #0, .LBB0_1", "ret"],
            "tbnz on the counter": [
                ".LBB0_1:", "sub x9, x9, #1", "tbnz x9, #3, .LBB0_1", "ret"],
            "counter also written from data": [
                ".LBB0_1:", "ldr x0, [x1]", "add x9, x9, x0", "subs x9, x9, #1",
                "b.ne .LBB0_1", "ret"],
            "counter loaded in the loop": [
                ".LBB0_1:", "ldr x9, [x1]", "sub x9, x9, #1", "cbnz x9, .LBB0_1", "ret"],
            "counter as a writeback base": [
                ".LBB0_1:", "ldr q0, [x9], #16", "subs x9, x9, #1", "b.ne .LBB0_1", "ret"],
            "counter selected by csel": [
                ".LBB0_1:", "subs x9, x9, #1", "csel x9, x9, x0, ne", "cmp x9, #0",
                "b.ne .LBB0_1", "ret"],
            "cmp against a register written in the loop": [
                ".LBB0_1:", "add x9, x9, #1", "ldr x12, [x1]", "cmp x9, x12",
                "b.ne .LBB0_1", "ret"],
            "a ccmp chain on data": [
                ".LBB0_1:", "subs x9, x9, #1", "ccmp x0, #0, #4, ne", "b.ne .LBB0_1", "ret"],
            "tst": [".LBB0_1:", "sub x9, x9, #1", "tst x9, #7", "b.ne .LBB0_1", "ret"],
            "flags from a carry": [
                ".LBB0_1:", "sub x9, x9, #1", "adcs x0, x0, x2", "b.ne .LBB0_1", "ret"],
            "a never-stepped register": [
                ".LBB0_1:", "ldr q0, [x1]", "cmp x9, #0", "b.ne .LBB0_1", "ret"],
            "outside any loop": ["subs x9, x9, #1", "b.ne .LBB0_1", "add x0, x0, x0",
                                 ".LBB0_1:", "ret"],
            "a call in the loop": [
                ".LBB0_1:", "bl helper", "subs x9, x9, #1", "b.ne .LBB0_1", "ret"],
            "an unknown instruction in the loop": [
                ".LBB0_1:", "msr nzcv, x0", "subs x9, x9, #1", "b.ne .LBB0_1", "ret"],
            "an unknown instruction between the flags and the branch": [
                ".LBB0_1:", "subs x9, x9, #1", "frobnicate x0", "b.ne .LBB0_1", "ret"],
            "a secret branch alongside neon tbl/usubw": [
                "mov x8, xzr", ".LBB0_1:",
                "tbl v2.16b, { v16.16b, v17.16b }, v0.16b",
                "usubw v26.4s, v7.4s, v21.4h",
                "usubw2 v1.4s, v7.4s, v5.8h",
                "ldr x0, [x1]", "cmp x0, #0", "b.eq .LBB0_1", "ret"],
            "br indirect": ["adr x16, .LBB0_1", "br x16", ".LBB0_1:", "ret"],
            "blr indirect": ["blr x8", "ret"],
        }
        helper = "\t.type helper,@function\nhelper:\n\tret\n\t.size helper, .-helper\n"
        for name, lines in cases.items():
            with self.subTest(name):
                failures, excused = self.run_on(lines, extra="\n" + helper)
                self.assertTrue(failures, name)
                self.assertFalse(excused.get((self.TWO, "counter loop")), (name, excused))

    HELPER = ("\t.type _RNv4test6helper,%function\n_RNv4test6helper:\n\tret\n"
              "\t.size _RNv4test6helper, .-_RNv4test6helper\n"
              "\t.type helper,%function\nhelper:\n\tret\n\t.size helper, .-helper\n")

    def test_a_call_to_a_function_in_the_file_keeps_a_preserved_counter(self):
        for counter in ("x19", "x24", "x28"):
            with self.subTest(counter):
                failures, excused = self.run_on([
                    f"mov {counter}, #114", ".LBB0_1:", "mov x0, x20", "bl _RNv4test6helper",
                    f"sub {counter}, {counter}, #1", f"cbnz {counter}, .LBB0_1", "ret"],
                    extra="\n" + self.HELPER)
                self.assertEqual(failures, [])
                self.assertEqual(excused, collections.Counter({(self.TWO, "counter loop"): 1}))

    def test_but_not_one_the_call_may_change(self):
        cases = {
            "counter in x8": [".LBB0_1:", "bl _RNv4test6helper", "sub x8, x8, #1", "cbnz x8, .LBB0_1", "ret"],
            "counter in x18": [".LBB0_1:", "bl _RNv4test6helper", "subs x18, x18, #1", "b.ne .LBB0_1", "ret"],
            "a call through a register": [
                ".LBB0_1:", "blr x9", "sub x19, x19, #1", "cbnz x19, .LBB0_1", "ret"],
            "a call to memcpy": [
                ".LBB0_1:", "bl memcpy", "sub x19, x19, #1", "cbnz x19, .LBB0_1", "ret"],
            "flags set before the call": [
                ".LBB0_1:", "subs x19, x19, #1", "bl _RNv4test6helper", "b.ne .LBB0_1", "ret"],
            "a callee named by hand": [
                ".LBB0_1:", "bl helper", "sub x19, x19, #1", "cbnz x19, .LBB0_1", "ret"],
        }
        for name, lines in cases.items():
            with self.subTest(name):
                failures, excused = self.run_on(lines, extra="\n" + self.HELPER)
                self.assertTrue(failures, name)
                self.assertFalse(excused.get((self.TWO, "counter loop")), (name, excused))

    def test_one_more_than_the_ceiling_fails(self):
        two = self.SUBS[:-1] + [line.replace("LBB0_1", "LBB0_2") for line in self.SUBS]
        failures, excused = self.run_on(two, self.ONE)
        self.assertEqual(excused[(self.ONE, "counter loop")], 2)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("more than the 1 reviewed", failures[0])
        self.assertIn("AARCH64_EXCUSE_CEILINGS", failures[0])
        self.assertEqual(self.run_on(self.SUBS, self.ONE)[0], [])
        for probe, rules in audit.AARCH64_EXCUSE_CEILINGS.items():
            for rule, ceiling in rules.items():
                with self.subTest(probe=probe, rule=rule):
                    self.assertEqual(audit.over_ceiling(
                        self.A64, collections.Counter({(probe, rule): ceiling})), [])
                    self.assertEqual(len(audit.over_ceiling(
                        self.A64, collections.Counter({(probe, rule): ceiling + 1}))), 1)

    def test_a_probe_not_listed_excuses_nothing(self):
        for probe in ("ct_ghash_pmull_mul", "ct_reduce_q", "ct_aes256_armv8_encrypt"):
            for lines in (self.SUBS, self.CMP, self.CBNZ):
                with self.subTest(probe=probe, shape=lines[0]):
                    failures, excused = self.run_on(lines, probe)
                    self.assertTrue(failures)
                    self.assertFalse(excused)
            self.assertNotIn(probe, audit.AARCH64_EXCUSE_CEILINGS)
        self.assertTrue(set(audit.AARCH64_EXCUSE_CEILINGS)
                        <= set(audit.AARCH64_ONLY) | set(audit.ED448) | set(audit.P521_58)
                        | set(audit.NIST_64) | set(audit.P384_FIELD)
                        | set(audit.PQ_ENCODE_64))

    def test_x86_ceilings_do_not_apply_on_aarch64(self):
        # A probe with an x86-64 ceiling and no aarch64 one excuses nothing
        # here, and the reverse.
        failures, excused = self.run_on(self.SUBS, "ct_reduce_q")
        self.assertTrue(failures)
        # Only Ed448's, P-521's 58-bit field's, the NIST window reads',
        # P-384's portable field's, and the 64-bit PQ encode probes compile on
        # both, and each target's ceilings were read from its own assembly.
        self.assertTrue(set(audit.AARCH64_EXCUSE_CEILINGS) & set(audit.X86_EXCUSE_CEILINGS)
                        <= set(audit.ED448) | set(audit.P521_58) | set(audit.NIST_64)
                        | set(audit.P384_FIELD) | set(audit.PQ_ENCODE_64))

    def test_a_counter_branch_inside_the_loop_is_not(self):
        failures, excused = self.run_on([
            ".LBB0_1:", "add x9, x9, #1", "cmp x9, #7", "b.ne .LBB0_2", "ldr q0, [x1]",
            ".LBB0_2:", "cmp x9, #32", "b.ne .LBB0_1", "ret"])
        self.assertEqual(failures, [f"{self.TWO}: b.ne .LBB0_2"])
        self.assertEqual(excused[(self.TWO, "counter loop")], 1)

    def test_an_unconditional_jump_is_not_excused(self):
        failures, _ = self.run_on(["b .LBB0_1", ".LBB0_1:", "ret"])
        self.assertEqual(failures, [f"{self.TWO}: b .LBB0_1"])


class BuildTests(unittest.TestCase):
    def setUp(self):
        # These tests place the build under a temporary ROOT; a
        # CARGO_TARGET_DIR from the caller's environment would move it.
        environment = mock.patch.dict(audit.os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        audit.os.environ.pop("CARGO_TARGET_DIR", None)

    def test_stale_artifacts_cannot_hide_a_current_branch(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(audit, "ROOT", Path(directory)):
            stale_dir = Path(directory) / "target/ct-audit" / audit.TARGETS[0] / "release/deps"
            stale_dir.mkdir(parents=True)
            (stale_dir / "ct_audit-old.s").write_text(assembly(), encoding="utf-8")
            (stale_dir / "ct_audit-older.s").write_text(assembly(), encoding="utf-8")
            outputs = []
            compiler = fake_toolchain(assembly("jne .L1"), outputs)

            with mock.patch.object(audit.subprocess, "run", side_effect=compiler), no_llc():
                for _ in range(2):
                    current = audit.build_probe(audit.TARGETS[0])
                    self.assertEqual(len(audit.inspect(current, audit.TARGETS[0])), len(audit.symbols_for(audit.TARGETS[0])))
            self.assertNotEqual(outputs[0], outputs[1])
            latest = Path(directory) / "target/ct-audit/probes" / f"{audit.TARGETS[0]}.s"
            self.assertEqual(latest.read_text(encoding="utf-8"), assembly("jne .L1"))

    def test_missing_current_output_fails_even_with_a_previous_pass(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(audit, "ROOT", Path(directory)):
            latest = Path(directory) / "target/ct-audit/probes" / f"{audit.TARGETS[0]}.s"
            latest.parent.mkdir(parents=True)
            latest.write_text(assembly(), encoding="utf-8")
            with mock.patch.object(audit.subprocess, "run"), no_llc():
                with self.assertRaisesRegex(ValueError, "did not produce"):
                    audit.build_probe(audit.TARGETS[0])
            # The object and bitcode written, and llc printing nothing.
            with mock.patch.object(audit.subprocess, "run",
                                   side_effect=fake_toolchain(assembly(), printed=False)), \
                    no_llc():
                with self.assertRaisesRegex(ValueError, "did not produce the requested assembly"):
                    audit.build_probe(audit.TARGETS[0])
            # On a target whose text rustc prints, rustc printing nothing.
            with mock.patch.object(audit.subprocess, "run",
                                   side_effect=fake_toolchain(assembly(), printed=False)):
                with self.assertRaisesRegex(ValueError, "did not produce the requested assembly"):
                    audit.build_probe("thumbv7em-none-eabihf")

    def test_compiler_failure_is_not_replaced_by_cached_output(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(audit, "ROOT", Path(directory)):
            with mock.patch.object(audit.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "cargo")):
                with self.assertRaises(subprocess.CalledProcessError):
                    audit.build_probe(audit.TARGETS[0])


class StackResidueTests(unittest.TestCase):
    """The STACK_CLEAN rule: a store into a function's own frame must be
    covered by a later store of zeros before it returns."""

    X86 = "x86_64-unknown-linux-gnu"
    A64 = "aarch64-unknown-linux-gnu"

    def residue(self, lines, target=X86):
        return audit.stack_residue([f"\t{line}" for line in lines], target)

    def test_a_spilled_register_is_reported_where_it_was_stored(self):
        found = self.residue(["pushq %rbx", "subq $16, %rsp", "movq %rcx, 8(%rsp)",
                              "addq $16, %rsp", "popq %rbx", "retq"])
        self.assertEqual(len(found), 1)
        self.assertIn("bytes -16 to -9", found[0])
        self.assertIn("movq %rcx, 8(%rsp)", found[0])

    def test_a_store_wiped_with_zeros_is_not(self):
        self.assertEqual(self.residue(["subq $16, %rsp", "movq %rcx, 8(%rsp)",
                                       "movq $0, 8(%rsp)", "addq $16, %rsp", "retq"]), [])
        self.assertEqual(self.residue(["movdqu %xmm1, -16(%rsp)", "pxor %xmm0, %xmm0",
                                       "movdqu %xmm0, -16(%rsp)", "retq"]), [])
        self.assertEqual(self.residue(["movl %esi, -12(%rsp)", "xorl %eax, %eax",
                                       "movq %rax, -16(%rsp)", "retq"]), [])

    def test_a_partial_wipe_leaves_the_rest(self):
        found = self.residue(["movdqu %xmm1, -16(%rsp)", "movq $0, -16(%rsp)", "retq"])
        self.assertEqual(len(found), 1)
        self.assertIn("bytes -8 to -1", found[0])

    def test_a_vector_register_is_reported_unless_zeroed(self):
        self.assertEqual(len(self.residue(["movdqa %xmm3, -32(%rsp)", "retq"])), 1)
        self.assertEqual(self.residue(["pxor %xmm3, %xmm3", "movdqa %xmm3, -32(%rsp)",
                                       "retq"]), [])

    def test_callee_saved_registers_are_the_callers_until_written(self):
        self.assertEqual(self.residue(["pushq %rbp", "pushq %r15", "popq %r15",
                                       "popq %rbp", "retq"]), [])
        self.assertEqual(len(self.residue(["movq %rdi, %rbx", "pushq %rbx", "popq %rbx",
                                           "retq"])), 1)
        self.assertEqual(len(self.residue(["pushq %rax", "popq %rax", "retq"])), 1)

    def test_stack_addresses_and_constants_are_not_secrets(self):
        self.assertEqual(self.residue(["leaq -96(%rsp), %rax", "movq %rax, -104(%rsp)",
                                       "movq %rsp, %rcx", "movq %rcx, -112(%rsp)",
                                       "movq $5, -120(%rsp)", "retq"]), [])

    def test_stores_through_a_stack_address_are_placed(self):
        found = self.residue(["subq $32, %rsp", "leaq 16(%rsp), %rdi",
                              "movq %rdx, 8(%rdi)", "addq $32, %rsp", "retq"])
        self.assertEqual(len(found), 1)
        self.assertIn("bytes -8 to -1", found[0])

    def test_stores_elsewhere_are_not_the_frames(self):
        self.assertEqual(self.residue(["movq %rcx, 8(%rdi)", "movdqu %xmm0, (%rdx)",
                                       "retq"]), [])

    def test_a_stack_address_passed_to_a_call_fails(self):
        found = self.residue(["subq $24, %rsp", "leaq 8(%rsp), %rdi", "callq f",
                              "addq $24, %rsp", "retq"])
        self.assertEqual(len(found), 1)
        self.assertIn("passed to a call", found[0])

    def test_an_indexed_store_or_an_unfollowed_stack_pointer_fails(self):
        self.assertIn("indexed", self.residue(["movq %rcx, -96(%rsp,%rax,8)", "retq"])[0])
        self.assertIn("indexed", self.residue(["movb %cl, -96(%rsp,%rax)", "retq"])[0])
        self.assertIn("not followed", self.residue(["andq $-32, %rsp", "retq"])[0])

    def test_arithmetic_into_the_frame_is_a_store(self):
        # The NIST recoding's shape: words zeroed, a byte or'd into one,
        # nothing cleared after (docs/CONSTANT_TIME.md, "The NIST curves'
        # whole multiplications, probed").
        found = self.residue(["xorps %xmm0, %xmm0", "movaps %xmm0, -16(%rsp)",
                              "orq %r11, -16(%rsp)", "retq"])
        self.assertEqual(len(found), 1)
        self.assertIn("bytes -16 to -9", found[0])
        self.assertIn("orq %r11, -16(%rsp)", found[0])
        for line, where in (("addl %ecx, -4(%rsp)", "bytes -4 to -1"),
                            ("xorb %al, -1(%rsp)", "bytes -1 to -1"),
                            ("adcq %rdx, -8(%rsp)", "bytes -8 to -1"),
                            ("shlq %cl, -8(%rsp)", "bytes -8 to -1"),
                            ("negq -8(%rsp)", "bytes -8 to -1"),
                            ("notl -4(%rsp)", "bytes -4 to -1"),
                            ("incq -8(%rsp)", "bytes -8 to -1")):
            found = self.residue([line, "retq"])
            self.assertEqual(len(found), 1, line)
            self.assertIn(where, found[0])
        # A zero source does not clear it, and an or of zeros is not a wipe.
        xor = self.residue(["movq %rcx, -8(%rsp)", "xorl %eax, %eax",
                            "orq %rax, -8(%rsp)", "retq"])
        self.assertEqual(len(xor), 1)
        self.assertEqual(len(self.residue(["movq %rcx, -8(%rsp)", "andq $0, -8(%rsp)",
                                           "retq"])), 1)

    def test_arithmetic_into_the_frame_cleared_after_is_not(self):
        self.assertEqual(self.residue(["orq %r11, -16(%rsp)", "subq %rax, -8(%rsp)",
                                       "movq $0, -16(%rsp)", "movq $0, -8(%rsp)",
                                       "retq"]), [])
        # A constant into a slot holding none, and arithmetic elsewhere.
        self.assertEqual(self.residue(["addq $1, -8(%rsp)", "orq %rax, 8(%rdi)",
                                       "negq (%rdx)", "retq"]), [])

    def test_indexed_arithmetic_into_the_frame_fails(self):
        found = self.residue(["orq %r11, -88(%rsp,%r10)", "movq $0, -88(%rsp)", "retq"])
        self.assertEqual(len(found), 1)
        self.assertIn("indexed store into the stack: orq %r11, -88(%rsp,%r10)", found[0])

    def test_aarch64_spills_and_their_wipes(self):
        found = self.residue(["sub sp, sp, #32", "str x8, [sp, #8]", "add sp, sp, #32",
                              "ret"], self.A64)
        self.assertEqual(len(found), 1)
        self.assertIn("bytes -24 to -17", found[0])
        self.assertEqual(self.residue(["sub sp, sp, #32", "stp q0, q1, [sp]",
                                       "stp xzr, xzr, [sp]", "str xzr, [sp, #16]",
                                       "str xzr, [sp, #24]", "add sp, sp, #32", "ret"],
                                      self.A64), [])
        self.assertEqual(len(self.residue(["sub sp, sp, #32", "stp q0, q1, [sp]",
                                           "str xzr, [sp]", "add sp, sp, #32", "ret"],
                                          self.A64)), 1)

    def test_aarch64_saves_addresses_and_calls(self):
        self.assertEqual(self.residue(["stp x29, x30, [sp, #-32]!", "str d8, [sp, #16]",
                                       "mov x29, sp", "mov x9, sp", "str x9, [sp, #24]",
                                       "ldr d8, [sp, #16]", "ldp x29, x30, [sp], #32",
                                       "ret"], self.A64), [])
        self.assertEqual(len(self.residue(["mov x19, x0", "str x19, [sp, #-8]", "ret"],
                                          self.A64)), 1)
        self.assertEqual(len(self.residue(["fmov d8, x1", "str d8, [sp, #-8]", "ret"],
                                          self.A64)), 1)
        self.assertIn("passed to a call", self.residue(
            ["sub sp, sp, #16", "mov x0, sp", "bl f", "add sp, sp, #16", "ret"],
            self.A64)[0])

    def test_other_targets_are_not_read(self):
        self.assertEqual(self.residue(["str r0, [sp, #4]"], "thumbv7em-none-eabihf"), [])


class ToolchainPinTests(unittest.TestCase):
    """The probe build's compiler is pinned in scripts/ct-audit, and rustup
    reads that pin only from the working directory."""

    def test_the_pin_is_an_exact_release_covering_every_target(self):
        channel = audit.pinned_channel()
        self.assertRegex(channel, r"^\d+\.\d+\.\d+$")
        text = (audit.HARNESS / "rust-toolchain.toml").read_text(encoding="utf-8")
        for target in audit.TARGETS:
            self.assertIn(f'"{target}"', text)
        self.assertIn('"llvm-tools"', text)

    def test_only_the_pinned_compiler_is_accepted(self):
        audit.check_compiler("rustc 1.100.0 (0ef1bc386 2026-11-09)", "1.100.0")
        for version in ("rustc 1.100.1 (0ef1bc386 2026-11-09)",
                        "rustc 1.101.0-nightly (0ef1bc386 2026-11-09)",
                        "rustc 1.100.00 (0ef1bc386 2026-11-09)", ""):
            with self.assertRaisesRegex(ValueError, "pinned to rustc 1.100.0"):
                audit.check_compiler(version, "1.100.0")
        for channel in ("stable", "1.100", "nightly-2026-11-09"):
            with self.assertRaisesRegex(ValueError, "not an exact release"):
                audit.check_compiler("rustc 1.100.0 (0ef1bc386 2026-11-09)", channel)

    def test_every_compiler_runs_where_the_pin_is_read(self):
        directories = []

        fake = fake_toolchain(assembly())

        def run(args, cwd=None, **kwargs):
            directories.append(cwd)
            return fake(args, **kwargs)

        with tempfile.TemporaryDirectory() as directory,                 mock.patch.object(audit, "build_root", return_value=Path(directory)),                 mock.patch.object(audit.subprocess, "run", side_effect=run), no_llc():
            audit.build_probe(audit.TARGETS[0])
            with self.assertRaises(ValueError):
                audit.external_body("thumbv6m-none-eabi", "__aeabi_lmul")
        # cargo, llc, and external_body's rustc
        self.assertEqual(directories, [audit.HARNESS, audit.HARNESS, audit.HARNESS])
        self.assertTrue((audit.HARNESS / "rust-toolchain.toml").is_file())

    def test_llc_is_the_pinned_toolchains_and_found_where_the_pin_is_read(self):
        """llc_tool asks the rustc that answers in the harness directory for
        its sysroot and version, and takes the llc in that sysroot only if it
        was built with that rustc."""
        good = "LLVM (http://llvm.org/):\n  LLVM version 23.1.5-rust-1.100.0-stable\n"
        vv = "rustc 1.100.0 (0ef1bc386 2026-11-09)\nrelease: 1.100.0\nLLVM version: 23.1.5\n"
        for llc_version, ok in ((good, True),
                                (good.replace("rust-1.100.0", "rust-1.101.0"), False)):
            with self.subTest(llc_version=llc_version), \
                    tempfile.TemporaryDirectory() as sysroot:
                tool = Path(sysroot) / "lib/rustlib/x86_64-pc-windows-msvc/bin/llc.exe"
                tool.parent.mkdir(parents=True)
                tool.write_bytes(b"")
                (tool.parent / "llvm-objdump.exe").write_bytes(b"")
                directories = []

                def run(args, cwd=None, **_):
                    directories.append(cwd)
                    out = {"--print": sysroot, "--version": llc_version, "-vV": vv}[args[1]]
                    return subprocess.CompletedProcess(args, 0, stdout=out)

                audit.llc_tool.cache_clear()
                self.addCleanup(audit.llc_tool.cache_clear)
                with mock.patch.object(audit.subprocess, "run", side_effect=run):
                    if ok:
                        self.assertEqual(audit.llc_tool(), str(tool))
                    else:
                        with self.assertRaisesRegex(ValueError, "not the one built with"):
                            audit.llc_tool()
                self.assertEqual(directories, [audit.HARNESS] * 3)
        with tempfile.TemporaryDirectory() as sysroot, \
                mock.patch.object(audit.subprocess, "run", return_value=subprocess.CompletedProcess(
                    [], 0, stdout=sysroot)):
            audit.llc_tool.cache_clear()
            with self.assertRaisesRegex(ValueError, "llc not found"):
                audit.llc_tool()

    def test_only_the_llc_built_with_the_pinned_rustc_is_accepted(self):
        audit.check_llc("LLVM (http://llvm.org/):\n  LLVM version 23.1.5-rust-1.100.0-stable\n",
                        "23.1.5", "1.100.0")
        for version in ("  LLVM version 23.1.5\n",                       # upstream llc
                        "  LLVM version 23.1.6-rust-1.100.0-stable\n",   # another LLVM
                        "  LLVM version 23.1.50-rust-1.100.0-stable\n",
                        "  LLVM version 23.1.5-rust-1.101.0-stable\n",   # another release
                        "  LLVM version 23.1.5-rust-1.100.00-stable\n", ""):
            with self.assertRaisesRegex(ValueError, "not the one built with rustc 1.100.0"):
                audit.check_llc(version, "23.1.5", "1.100.0")
        with mock.patch.object(audit.subprocess, "run", return_value=subprocess.CompletedProcess(
                [], 0, stdout="rustc 1.100.0\nrelease: 1.100.0\n")):
            with self.assertRaisesRegex(ValueError, "names no LLVM version"):
                audit.rustc_llvm()


class ObjectCodeTests(unittest.TestCase):
    """The object pass: llvm-objdump's disassembly rebuilt into the text's
    shape and read under the same rules, and the probes whose object code is
    not the text's found."""

    X86 = "x86_64-unknown-linux-gnu"

    @staticmethod
    def objdump(bodies=None):
        """A disassembly of every x86-64 probe: `ret`, or what `bodies` gives."""
        bodies = bodies or {}
        out = ["", "probe.o:\tfile format elf64-x86-64", "", "Disassembly of section .text:"]
        for name in audit.symbols_for("x86_64-unknown-linux-gnu"):
            out += ["", f"0000000000000000 <{name}>:"]
            out += bodies.get(name, ["       0:      \tretq"])
        return "\n".join(out) + "\n"

    def test_the_rebuilt_text_reads_like_the_compilers(self):
        dis = self.objdump({"ct_zero_4": [
            "       0:      \tpushq\t%rbx",
            "       1:      \tmovabsq\t$0xffffffffffffffff, %rax # imm = 0xFFFFFFFFFFFFFFFF",
            "       b:      \taddb\t$0xff, %al",
            "       d:      \tmovdqa\t(%rip), %xmm0           # 0x15 <ct_zero_4+0x15>",
            "\t\t0000000000000011:  R_X86_64_PC32\t.LCPI7_0-0x4",
            "      15:      \tcallq\t0x1a <ct_zero_4+0x1a>",
            "\t\t0000000000000016:  R_X86_64_PLT32\t.text.helper-0x4",
            "      1a:      \tcallq\t*(%rip)                 # 0x20 <ct_zero_4+0x20>",
            "\t\t000000000000001c:  R_X86_64_GOTPCREL\tmemset-0x4",
            "      20:      \tmovq\t$0x0, -0x8(%rsp,%rax)",
            "      29:      \tnopw\t%cs:(%rax,%rax)",
            "      33:      \tdecq\t%rax",
            "      36:      \tjne\t0x20 <ct_zero_4+0x20>",
            "      38:      \tpopq\t%rbx",
            "      39:      \tretq",
        ]})
        body = audit.bodies(audit.object_assembly(dis), ("ct_zero_4",))["ct_zero_4"]
        self.assertEqual([l.strip() for l in body], [
            "pushq\t%rbx",
            "movabsq\t$-1, %rax",
            "addb\t$-1, %al",
            "movdqa\t.LCPI7_0(%rip), %xmm0",
            "callq\thelper",
            "callq\t*memset@GOTPCREL(%rip)",
            ".Lobj{}_20:".format(audit.symbols_for(self.X86).index("ct_zero_4")),
            "movq\t$0, -8(%rsp,%rax)",
            "decq\t%rax",
            "jne\t.Lobj{}_20".format(audit.symbols_for(self.X86).index("ct_zero_4")),
            "popq\t%rbx",
            "retq",
        ])

    def test_a_branch_in_the_object_fails_where_the_text_had_none(self):
        dis = self.objdump({"ct_zero_4": [
            "       0:      \ttestq\t%rdi, %rdi",
            "       3:      \tjne\t0x6 <ct_zero_4+0x6>",
            "       5:      \tretq",
            "       6:      \tretq",
        ]})
        found = audit.inspect(audit.object_assembly(dis), self.X86)
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0].startswith("ct_zero_4: jne"), found)
        self.assertEqual(audit.inspect(audit.object_assembly(self.objdump()), self.X86), [])

    def test_a_branch_into_an_instruction_is_refused(self):
        dis = self.objdump({"ct_zero_4": [
            "       0:      \tmovq\t$0x1, %rax",
            "       7:      \tjmp\t0x2 <ct_zero_4+0x2>",
        ]})
        with self.assertRaisesRegex(ValueError, "not an instruction"):
            audit.object_assembly(dis)

    def test_code_that_prints_alike_is_the_same_and_a_rebased_loop_is_not(self):
        text = "\n".join(f"\t.type\t{n},@function\n{n}:\n\tretq\n\t.size\t{n}, .Lfunc_end-{n}"
                         for n in audit.symbols_for(self.X86))
        loop = ("ct_zero_4:\n\txorl\t%eax, %eax\n\t.p2align\t4\n.LBB3_1:\n"
                "\tmovq\t$0, 16(%rsp,%rax)\n\taddb\t$255, %al\n\taddq\t$8, %rax\n"
                "\tcmpq\t$-8, %rax  # imm\n"
                "\tjne\t.LBB3_1\n\tretq\n")
        text = text.replace("ct_zero_4:\n\tretq\n", loop)
        same = self.objdump({"ct_zero_4": [
            "       0:      \txorl\t%eax, %eax",
            "       2:      \tnopw\t(%rax,%rax)",
            "      10:      \tmovq\t$0x0, 0x10(%rsp,%rax)",
            "      19:      \taddb\t$0xff, %al",
            "      1b:      \taddq\t$0x8, %rax",
            "      1d:      \tcmpq\t$-0x8, %rax",
            "      21:      \tjne\t0x10 <ct_zero_4+0x10>",
            "      23:      \tretq",
        ]})
        names = audit.symbols_for(self.X86)
        self.assertEqual(audit.code_differs(text, audit.object_assembly(same), names), [])
        rebased = same.replace("$0x0, 0x10(%rsp,%rax)", "$0x0, 0x8(%rsp,%rax)")
        self.assertEqual(audit.code_differs(text, audit.object_assembly(rebased), names),
                         ["ct_zero_4"])

    def test_a_probe_whose_object_is_not_its_text_fails(self):
        """The text is llc's print of the object's bitcode, so any probe whose
        object differs fails, wiped or not: the wiped ones because the wipe
        rules read markers the object has not got, the rest because nothing
        read from the text then holds for what ships."""
        text = "\n".join(f"\t.type\t{n},@function\n{n}:\n\tretq\n\t.size\t{n}, .Lfunc_end-{n}"
                         for n in audit.symbols_for(self.X86))
        wiped = audit.X86_WIPED[0]
        other = next(n for n in audit.symbols_for(self.X86)
                     if n not in audit.X86_WIPED and n not in audit.X86_WIPED_ALL)
        changed = ["       0:      \tpxor\t%xmm0, %xmm0", "       4:      \tretq"]
        for dis, expected in ((self.objdump(), []),
                              (self.objdump({wiped: changed}), [wiped]),
                              (self.objdump({other: changed}), [other])):
            with self.subTest(expected=expected), \
                    mock.patch.object(audit, "disassemble", return_value=dis), \
                    mock.patch.object(audit, "stack_failures", return_value=[]):
                found, differ = audit.object_failures(text, self.X86, collections.Counter())
                self.assertEqual(differ, expected)
                self.assertEqual([f for f in found if "not the text llc printed" in f],
                                 [f"{p}: the object code is not the text llc printed from its "
                                  "bitcode" for p in expected])

    def test_the_text_and_object_come_from_one_compile_without_rustcs_assembly(self):
        """An object target asks rustc for the object and use-list-preserving
        bitcode, never for assembly (whose emission clones the module), and
        llc prints the text from that bitcode; other targets ask for
        assembly alone. Each output must exist."""
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(audit, "build_root", return_value=Path(directory)), no_llc():
            calls = []
            fake = fake_toolchain(assembly())

            def compiler(command, **kwargs):
                calls.append(command)
                return fake(command, **kwargs)

            with mock.patch.object(audit.subprocess, "run", side_effect=compiler):
                for features in (None, ("bmi2", "adx")):
                    calls.clear()
                    audit.build_probe(self.X86, features)
                    cargo, llc = calls
                    self.assertEqual(sorted(a.split("=")[0] + "=" + a.split("=")[1]
                                            for a in cargo if a.startswith("--emit=")),
                                     ["--emit=llvm-bc", "--emit=obj"])
                    self.assertIn("llvm-args=-preserve-bc-uselistorder", cargo)
                    self.assertEqual(llc[0], "llc")
                    self.assertEqual(Path(llc[llc.index("-o") - 1]).suffix, ".bc")
                    self.assertTrue(audit.probe_object(self.X86, features).is_file())
                calls.clear()
                audit.build_probe("thumbv7em-none-eabihf")
                (cargo,) = calls
                self.assertEqual([a for a in cargo if a.startswith("--emit=")][0][:11],
                                 "--emit=asm=")
                self.assertEqual(len([a for a in cargo if a.startswith("--emit=")]), 1)
                self.assertNotIn("llvm-args=-preserve-bc-uselistorder", cargo)
            for missing, message in ((dict(obj=False), "requested object"),
                                     (dict(bitcode=False), "requested bitcode")):
                with self.subTest(missing=missing), mock.patch.object(
                        audit.subprocess, "run", side_effect=fake_toolchain(assembly(), **missing)):
                    with self.assertRaisesRegex(ValueError, f"did not produce the {message}"):
                        audit.build_probe(self.X86)

    def test_llc_is_given_the_target_machine_rustc_made(self):
        llc = audit.llc_command("llc", self.X86, None, "p.bc", "p.s")
        for arg in ("-O3", "-mcpu=x86-64", "-relocation-model=pic", "-function-sections",
                    "-data-sections", "-trap-unreachable", "-no-trap-after-noreturn",
                    "-asm-verbose=false"):
            self.assertIn(arg, llc)
        self.assertEqual(llc[-3:], ["p.bc", "-o", "p.s"])
        # GNU syntax, which this file reads, and no features a default build
        # did not ask for
        self.assertFalse(any("syntax" in a or a.startswith("-mattr") for a in llc))
        self.assertIn("-mattr=+bmi2,+adx",
                      audit.llc_command("llc", self.X86, ("bmi2", "adx"), "p.bc", "p.s"))
        for target in audit.OBJECT_TARGETS:
            self.assertIn(target, audit.TARGETS)
        with self.assertRaises(KeyError):
            audit.llc_command("llc", "thumbv7em-none-eabihf", None, "p.bc", "p.s")


if __name__ == "__main__":
    unittest.main()
