"""Negative controls on private copies. No mutation reaches the working tree."""
import json
import os
from pathlib import Path
import tempfile
import unittest

import certify
import compose_spec
import mapping
import recording

import check


class Detection(unittest.TestCase):
    def mutate(self, old, new, expected):
        source = check.SOURCE.read_text(encoding="utf-8")
        self.assertEqual(source.count(old), 1)
        with self.assertRaisesRegex(ValueError, expected):
            check.check_rust(source.replace(old, new))

    def test_exact_trace(self):
        # A coefficient differing by P would pass a congruence check.
        good = ["-1 1 0 1 0"] * 10 + ["1"]
        bad = good.copy()
        bad[9] = f"-1 1 0 {1-check.P} 0"
        with self.assertRaisesRegex(ValueError, "row 10"):
            check.check_states({1: good}, [1], bad)
        with self.assertRaisesRegex(ValueError, "number"):
            check.check_states({1: good}, [1], good[:-1])

    def test_low_word_shift(self):
        self.mutate(">> 20) as u64", ">> 19) as u64", "full-width recurrence")

    def test_wrong_coefficient_order(self):
        self.mutate("update_de(&mut st.d, &mut st.e, &t)",
                    "update_de(&mut st.e, &mut st.d, &t)", "coefficient invariant")

    def test_no_sign_correction(self):
        self.mutate("normalize(&mut d, f[4])", "normalize(&mut d, f[4] & 0)",
                    "canonical inverse")

    def test_nine_calls(self):
        self.mutate("round(&mut st);\n    let State", "let State", "ten calls")


class Evidence(unittest.TestCase):
    def test_unrecognized_listing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "changed.s"
            path.write_bytes(b"ct_fe64_invert:\nret\n")
            with self.assertRaisesRegex(ValueError, "unexpected release listing"):
                recording.pinned_listing(path)

    @unittest.skipUnless(os.getenv("FE64_RECORDING"), "set FE64_RECORDING for listing mutations")
    def test_register_flow(self):
        path = Path(os.environ["FE64_RECORDING"]) / "ct-audit.x86_64.intel.s"
        asm = path.read_text(encoding="utf-8")
        self.assertEqual(recording.check_listing(asm), (212, 1520))
        # Deliberately bypass only the file digest here. Each error must
        # be found by the instruction checks themselves.
        for old, new, failure in [
            ("mov\tr15, qword ptr [rdi + 80]", "mov\tr15, qword ptr [rdi + 120]", "batch 0"),
            ("sar\trax, 20", "sar\trax, 21", "batch 1"),
            ("imul\tr12, rdi", "imul\tr12, rdx", "round mismatch"),
            ("adc\tr11, rbx", "adc\tr11, r9", "unpaired ADC"),
            ("shrd\trbx, r9, 62", "shrd\trbx, r9, 61", "unmatched round"),
            ("4126245384908715493", "4126245384908715492", "round mismatch"),
            ("shld\trsi, r14, 7", "shld\trsi, r14, 6", "unmatched round"),
            ("mov\tqword ptr [rdi + 72], rcx", "mov\tqword ptr [rdi + 72], rdx", "round mismatch"),
        ]:
            start = asm.index("4fe643inv5round:")
            changed = asm[:start] + asm[start:].replace(old, new, 1)
            with self.subTest(change=old), self.assertRaisesRegex(ValueError, failure):
                recording.check_listing(changed)
        for old, new, failure in [
            ("[rsp + 112]", "[rsp + 72]", "firstPass"),
            ("add\teax, r8d", "add\teax, r9d", "pending"),
            ("shl\trax, 56", "shl\trax, 55", "joinWords"),
            ("adc\tr10, r8", "adc\tr10, r9", "storeWords"),
            ("mov\tqword ptr [rbx + 24], rsi", "mov\tqword ptr [rbx + 24], rdx", "storeWords"),
        ]:
            start = asm.index("mov\trsi, qword ptr [rsp + 32]", asm.index("ct_fe64_invert:"))
            changed = asm[:start] + asm[start:].replace(old, new, 1)
            with self.subTest(change=old), self.assertRaisesRegex(ValueError, failure):
                recording.check_listing(changed)

    def test_retry_has_to_resolve_same_formula(self):
        prefix = ("query 1: 5 ms, unsat\ncomposition 2 (level 0, 1 facts): final x: 60 ms, unknown\n"
                  "composition: final x asked again\n")
        retry = "composition 3 (level 0, 1 facts): final x: 72 ms, unsat\n"
        recording.check_trace(prefix + retry, 1, 3)
        for failure in ("", retry.replace("final x", "final y"), retry.replace("unsat", "unknown"),
                        retry.replace("3 (level", "4 (level")):
            with self.assertRaises(ValueError):
                recording.check_trace(prefix + failure, 1, 3)

    def test_unconfirmed_query(self):
        for bad in ("sat", "unknown"):
            with self.assertRaises(ValueError):
                recording.check_trace(f"query 1: 5 ms, {bad}", 1, 1)

    @unittest.skipUnless(os.getenv("IRONPROOF_ROOT"), "set IRONPROOF_ROOT for target mutations")
    def test_targets(self):
        targets = Path(os.environ["IRONPROOF_ROOT"]) / "ontology/targets"
        source = (check.HERE / "Inverse.lean").read_text(encoding="utf-8")
        raw = (targets / (recording.PREFIX+"round.json")).read_text(encoding="utf-8")
        mapping.check(json.loads(raw), source)
        for old, new in (("bits(G0p, 1)", "bits(F0p, 1)"),
                         ("bits(GL1, 40) ==", "bits(GL1, 39) =="),
                         ("Z1p == b0z20", "Z1p == b0z19"),
                         ("fo4 == Fn4", "fo4 == Gn4"),
                         ("2^62*(Dn0", "2^61*(Dn0")):
            with self.subTest(change=old), self.assertRaises(ValueError):
                mapping.check(json.loads(raw.replace(old, new)), source)
        with self.assertRaisesRegex(ValueError, "matrix translation"):
            mapping.check(json.loads(raw), source.replace("m3.v * q21", "m3.u * q21"))
        target = json.loads((targets / (recording.PREFIX+"invert.json")).read_bytes())
        mapping.caller(target)
        target["lemmas"][0]["calls"] = 9
        with self.assertRaises(ValueError):
            mapping.caller(target)

    def test_forbidden_words(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "T.lean"
            for word in compose_spec.FORBIDDEN_WORDS:
                path.write_text(f"theorem t : True := by\n  {word}\n", encoding="utf-8")
                with self.subTest(word=word), self.assertRaisesRegex(ValueError, "forbidden"):
                    compose_spec.check_forbidden(path)
            # A whole token only: a name that merely contains one is not refused.
            path.write_text("theorem sorryless_axiomatic : True := trivial\n", encoding="utf-8")
            compose_spec.check_forbidden(path)

    @unittest.skipUnless(os.getenv("IRONPROOF_ROOT"), "set IRONPROOF_ROOT for composition targets")
    def test_composition_targets(self):
        root = os.environ["IRONPROOF_ROOT"]
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("RoundSpec.lean", "NormalizeSpec.lean"):
                (Path(tmp) / name).write_bytes((check.HERE / name).read_bytes())
            compose_spec.check_targets(root, tmp)
            for name, old, new in (("RoundSpec.lean", "  g_200 : ((-(128 : Int)) ≤ (", "  g_200 : ((-(127 : Int)) ≤ ("),
                                   ("NormalizeSpec.lean", "structure NormalizeGoals", "structure NormalizeGoal")):
                path = Path(tmp) / name
                good = path.read_text(encoding="utf-8")
                self.assertEqual(good.count(old), 1)
                path.write_text(good.replace(old, new), encoding="utf-8")
                with self.subTest(file=name), self.assertRaisesRegex(ValueError, "differs"):
                    compose_spec.check_targets(root, tmp)
                path.write_text(good, encoding="utf-8")

    @unittest.skipUnless(os.getenv("FE64_RECORDING"), "set FE64_RECORDING for listing mutations")
    def test_listing(self):
        directory = Path(os.environ["FE64_RECORDING"])
        text = (directory / "ct-audit.x86_64.intel.s").read_text(encoding="utf-8")
        model = (check.HERE / "Select.lean").read_text(encoding="utf-8")
        recording.check_steps(text, model)
        start = text.index("4fe643inv5round:")
        for op in ("cmovs\trsi, r8", "cmovns\tr13, rbx", "sar\trbx"):
            changed = text[:start] + text[start:].replace(op, "nop", 1)
            with self.subTest(op=op), self.assertRaisesRegex(ValueError, "packed instruction"):
                recording.check_steps(changed, model)
        with self.assertRaisesRegex(ValueError, "packed step translation"):
            recording.check_steps(text, model.replace("w.g - w.f", "w.g + w.f"))
        entry = recording.translate(text)
        source = (check.HERE / "Entry.lean").read_text(encoding="utf-8")
        self.assertIn(entry, source)
        start = text.index("ct_fe64_invert:")
        before, after = text[:start], text[start:]
        changed = before + after.replace("shld\trsi, rdx, 6", "shld\trsi, rdx, 5", 1)
        self.assertNotIn(recording.translate(changed), source)
        with self.assertRaisesRegex(ValueError, "round call sequence"):
            recording.translate(before + after.replace("call\t", "nop\t", 1))


class Certification(unittest.TestCase):
    def test_unrecognized_query_archives(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache = root / "check-cache"
            cache.mkdir()
            (cache / (recording.CALLER + ".smt2")).write_bytes(b";; query 1\n")
            with self.assertRaisesRegex(ValueError, "unexpected caller query archive"):
                certify.query_bytes(root)
            bad_round = root / "bad-round.smt2"
            bad_round.write_bytes(b";; stage entry\n")
            with self.assertRaisesRegex(ValueError, "unexpected round query archive"):
                certify.round_query_bytes(bad_round)

    def test_caller_report_validation(self):
        good = [f"{i} 10 20 30 40" for i in range(1, certify.COUNT + 1)]
        self.assertEqual(certify.report(good), (20 * certify.COUNT, 30 * certify.COUNT, 40 * certify.COUNT))
        with self.assertRaisesRegex(ValueError, "missing or extra certificate"):
            certify.report(good[:-1])
        bad_zero = good.copy()
        bad_zero[0] = "1 10 20 0 40"
        with self.assertRaisesRegex(ValueError, "invalid certificate row"):
            certify.report(bad_zero)
        bad_order = good.copy()
        bad_order[0] = "2 10 20 30 40"
        with self.assertRaisesRegex(ValueError, "invalid certificate row"):
            certify.report(bad_order)
        bad_cols = good.copy()
        bad_cols[0] = "1 10 20 30"
        with self.assertRaisesRegex(ValueError, "invalid checker output"):
            certify.report(bad_cols)

    def test_round_report_validation(self):
        stages = [{"name": f"s{i}"} for i in range(certify.ROUND_STAGES)]
        good = [f"{i} s{min(i - 1, certify.ROUND_STAGES - 1)} 10 20 30 40 1"
                for i in range(1, certify.ROUND_COUNT + 1)]
        self.assertEqual(
            certify.report_round(good, stages),
            (20 * certify.ROUND_COUNT, 30 * certify.ROUND_COUNT, 40 * certify.ROUND_COUNT),
        )
        with self.assertRaisesRegex(ValueError, "missing or extra round certificate"):
            certify.report_round(good[:-1], stages)
        bad_sub = good.copy()
        bad_sub[0] = "1 s0 10 20 30 40 2"
        with self.assertRaisesRegex(ValueError, "invalid round certificate row"):
            certify.report_round(bad_sub, stages)
        bad_stage = good.copy()
        bad_stage[0] = "1 unknown 10 20 30 40 1"
        with self.assertRaisesRegex(ValueError, "unexpected round stage order"):
            certify.report_round(bad_stage, stages)
        with self.assertRaisesRegex(ValueError, "unexpected round target stage count"):
            certify.report_round(good, stages[:-1])


if __name__ == "__main__":
    unittest.main()
