"""The published AER-1 kit, probed against this package's receipts.

Expectations, stated before the run: the kit's own corpus passes in
full (positive control); a genuine corpus vector passes both the
core check and the reference-producer profile; this package's
synthetic receipts pass the core check (their committed bytes
recompute) and fail the producer profile on the missing `inputs`
member (a producer convention, not an interop requirement); the
T1 tampered receipt fails the core check, because its committed
bytes no longer match the hashes that commit to them.
"""
import json
import pathlib
import subprocess
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "src"))

import kit_probe  # noqa: E402

FIXTURES = ROOT / "fixtures"
KIT = ROOT / "tooling" / "kit"


def load_receipt(path):
    return json.loads(path.read_text())["execution_receipts"][0]


class TestKitProbe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = kit_probe.load_base_runner()

    def test_corpus_positive_control(self):
        proc = subprocess.run(
            [sys.executable, str(KIT / "conformance.py")],
            capture_output=True, text=True, cwd=str(KIT))
        self.assertEqual(proc.returncode, 0)
        self.assertIn("CONFORMANCE OK: 144 vectors, 147 checks",
                      proc.stdout)
        self.assertEqual(proc.stdout.count("PASS"), 147)

    def test_genuine_vector_passes_core_and_profile(self):
        genuine = json.loads(
            (KIT / "base/test-vectors/valid/receipt-01.json")
            .read_text())
        result = kit_probe.probe(self.mod, genuine, "genuine")
        self.assertEqual(result["core_check"], "PASS")
        self.assertEqual(result["reference_producer_profile"]
                         ["result"], "PASS")

    def test_synthetic_receipts_pass_core_fail_profile_on_inputs(self):
        for name in ("f_early_u1", "f_early_u2", "f_late_u1",
                     "f_late_u2"):
            with self.subTest(receipt=name):
                result = kit_probe.probe(
                    self.mod, load_receipt(FIXTURES / (name + ".json")),
                    name)
                self.assertEqual(result["core_check"], "PASS")
                profile = result["reference_producer_profile"]
                self.assertEqual(profile["result"], "FAIL")
                self.assertEqual(
                    profile["failures"],
                    ["reference-producer payload omits the 'inputs' "
                     "member"])

    def test_t1_tampered_receipt_fails_core(self):
        result = kit_probe.probe(
            self.mod,
            load_receipt(FIXTURES / "controls"
                         / "t1_tampered_payload.json"), "t1")
        self.assertEqual(result["core_check"], "FAIL")
        self.assertTrue(any("output_hash" in failure
                            for failure in
                            result["core_check_failures"]))

    def test_r2_remaining_receipt_still_passes_core(self):
        # R2 removes the receipt STATEMENTS, not the execution
        # receipt. The kit validates receipts only, so all it can
        # establish about the R2 evidence is that the remaining
        # execution receipt's committed bytes still verify; the
        # received finding rests on the (removed) statements and
        # is INDETERMINATE regardless of this result.
        import evaluator as ev
        for slug in ("f_early_u1", "f_early_u2", "f_late_u1",
                     "f_late_u2"):
            with self.subTest(receipt=slug):
                path = (FIXTURES / "controls" / ("r2_%s.json" % slug))
                result = kit_probe.probe(
                    self.mod, load_receipt(path), "r2_" + slug)
                self.assertEqual(result["core_check"], "PASS")
                finding = ev.evaluate(json.loads(path.read_text()))
                self.assertEqual(finding["received_rev"],
                                 "INDETERMINATE")


if __name__ == "__main__":
    unittest.main()
