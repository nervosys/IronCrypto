"""Negative controls on private copies. No mutation reaches the working tree."""
import json
import os
from pathlib import Path
import unittest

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


if __name__ == "__main__":
    unittest.main()
