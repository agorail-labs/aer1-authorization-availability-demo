"""Removal and tampering controls: each isolates one fact."""
import json
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "src"))

import evaluator as ev  # noqa: E402
from common import receipt_hashes_ok  # noqa: E402

FIXTURES = ROOT / "fixtures"
CONTROLS = FIXTURES / "controls"

BASE = {
    "F-EARLY-U1": ("2", "2", "2", "1", "CLAIM_OF_USE"),
    "F-EARLY-U2": ("2", "2", "2", "2", "CLAIM_OF_USE"),
    "F-LATE-U1": ("2", "2", "1", "1", "CLAIM_OF_USE"),
    "F-LATE-U2": ("2", "2", "1", "2", "CLAIM_OF_USE"),
}
SLUG = {"F-EARLY-U1": "f_early_u1", "F-EARLY-U2": "f_early_u2",
        "F-LATE-U1": "f_late_u1", "F-LATE-U2": "f_late_u2"}


def facts(result):
    return (result["effective_rev"], result["received_rev"],
            result["available_rev"], result["enforced_rev"],
            result["enforced_grade"])


def load_control(name):
    return json.loads((CONTROLS / name).read_text())


class TestRemovalControls(unittest.TestCase):
    def test_r1_availability_removed(self):
        for sid, base in BASE.items():
            with self.subTest(case=sid):
                result = ev.evaluate(load_control(
                    "r1_%s.json" % SLUG[sid]))
                expected = (base[0], base[1], "INDETERMINATE",
                            base[3], base[4])
                self.assertEqual(facts(result), expected)
                self.assertEqual(
                    result["findings"]["available"]["sufficiency"],
                    "INSUFFICIENT_NO_AVAILABILITY_STATEMENT_FOR_"
                    "ENFORCEMENT_POINT")

    def test_r1_removes_the_availability_flag_not_just_the_finding(self):
        # LATE-U2 carries USE_CLAIM_INCONSISTENT_WITH_AVAILABILITY;
        # with the availability evidence gone the flag must go too:
        # removal preserves uncertainty, it does not preserve the
        # discrepancy either
        result = ev.evaluate(load_control("r1_f_late_u2.json"))
        self.assertEqual(result["enforced_flags"], [])
        self.assertEqual(result["findings"]["enforced"]
                         ["availability_consistency"], "UNRESOLVED")

    def test_r2_receipts_removed(self):
        for sid, base in BASE.items():
            with self.subTest(case=sid):
                result = ev.evaluate(load_control(
                    "r2_%s.json" % SLUG[sid]))
                expected = (base[0], "INDETERMINATE", base[2],
                            base[3], base[4])
                self.assertEqual(facts(result), expected)

    def test_r3_history_truncated(self):
        for sid in BASE:
            with self.subTest(case=sid):
                result = ev.evaluate(load_control(
                    "r3_%s.json" % SLUG[sid]))
                if sid.endswith("U1"):
                    self.assertEqual(facts(result),
                                     ("1", "1", "1", "1",
                                      "CLAIM_OF_USE"))
                else:
                    # the rev-2 use claim has no issuer record to
                    # join to and is rejected; the other facts fall
                    # back to what revision-1 evidence establishes
                    self.assertEqual(facts(result),
                                     ("1", "1", "1", "INDETERMINATE",
                                      "CLAIM_OF_USE_REJECTED"))

    def test_r4_use_claim_stripped(self):
        for sid, base in BASE.items():
            with self.subTest(case=sid):
                result = ev.evaluate(load_control(
                    "r4_%s.json" % SLUG[sid]))
                expected = (base[0], base[1], base[2],
                            "INDETERMINATE", "NONE")
                self.assertEqual(facts(result), expected)
                self.assertEqual(
                    result["findings"]["enforced"]["sufficiency"],
                    "INSUFFICIENT_NO_USE_CLAIM_IN_PAYLOAD")

    def test_checked_in_controls_match_ablation_entry_point(self):
        # the same removals through the evaluator's ablation API
        # derive the same facts as the checked-in control fixtures
        pairs = [("availability_statements", "r1_%s.json"),
                 ("receipt_statements", "r2_%s.json"),
                 ("use_claim", "r4_%s.json")]
        for sid, slug in SLUG.items():
            base = json.loads((FIXTURES / (slug + ".json")).read_text())
            for drop, pattern in pairs:
                with self.subTest(case=sid, drop=drop):
                    via_api = ev.evaluate_with_ablation(base, drop)
                    via_file = ev.evaluate(load_control(pattern % slug))
                    self.assertEqual(facts(via_api), facts(via_file))


class TestTamperControls(unittest.TestCase):
    def test_t1_payload_tamper_rejected_before_findings(self):
        fx = load_control("t1_tampered_payload.json")
        # the statements' own digests still recompute: the tamper is
        # in the receipt's commitments, a different layer
        self.assertTrue(ev.verify_fixture_digests(fx))
        self.assertFalse(receipt_hashes_ok(fx["execution_receipts"][0]))
        with self.assertRaises(ev.EvidenceIntegrityError):
            ev.evaluate(fx)

    def test_t2_retimed_availability_is_digest_valid_but_moves_finding(self):
        fx = load_control("t2_retimed_availability.json")
        # honestly recomputed digest: the evidence set is internally
        # consistent, and the finding follows the edited assertion --
        # a digest is tamper-evidence over content, not
        # authentication of the asserted time
        self.assertTrue(ev.verify_fixture_digests(fx))
        result = ev.evaluate(fx)
        self.assertEqual(facts(result),
                         ("2", "2", "1", "1", "CLAIM_OF_USE"))

    def test_t3_swapped_statements_swap_the_finding(self):
        early = ev.evaluate(load_control(
            "t3_early_with_late_availability.json"))
        late = ev.evaluate(load_control(
            "t3_late_with_early_availability.json"))
        self.assertEqual(facts(early), ("2", "2", "1", "1",
                                        "CLAIM_OF_USE"))
        self.assertEqual(facts(late), ("2", "2", "2", "1",
                                       "CLAIM_OF_USE"))


if __name__ == "__main__":
    unittest.main()
