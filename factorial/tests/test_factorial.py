"""Factorial findings and held-constant evidence identity."""
import json
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "src"))

import evaluator as ev  # noqa: E402
from common import canonical_json, receipt_payload  # noqa: E402
import build_fixtures as bf  # noqa: E402

FIXTURES = ROOT / "fixtures"


def load(name):
    return json.loads((FIXTURES / name).read_text())


def labels(result):
    return {"effective": result["effective_rev"],
            "received": result["received_rev"],
            "available": result["available_rev"],
            "enforced": result["enforced_rev"],
            "grade": result["enforced_grade"],
            "flags": result["enforced_flags"],
            "conflicts": [c["code"] for c in result["conflicts"]]}


EXPECTED = {
    "F-EARLY-U1": {"effective": "2", "received": "2", "available": "2",
                   "enforced": "1", "grade": "CLAIM_OF_USE",
                   "flags": [], "conflicts": []},
    "F-EARLY-U2": {"effective": "2", "received": "2", "available": "2",
                   "enforced": "2", "grade": "CLAIM_OF_USE",
                   "flags": [],
                   "conflicts": []},
    "F-LATE-U1": {"effective": "2", "received": "2", "available": "1",
                  "enforced": "1", "grade": "CLAIM_OF_USE",
                  "flags": [], "conflicts": []},
    "F-LATE-U2": {"effective": "2", "received": "2", "available": "1",
                  "enforced": "2", "grade": "CLAIM_OF_USE",
                  "flags": ["USE_CLAIM_INCONSISTENT_WITH_AVAILABILITY"],
                  "conflicts": ["ENFORCED_NOT_AVAILABLE_AT_DECISION"]},
}

FILES = {"F-EARLY-U1": "f_early_u1.json", "F-EARLY-U2": "f_early_u2.json",
         "F-LATE-U1": "f_late_u1.json", "F-LATE-U2": "f_late_u2.json"}


class TestFactorialFindings(unittest.TestCase):
    def test_findings_table(self):
        for sid, expected in EXPECTED.items():
            with self.subTest(case=sid):
                self.assertEqual(labels(ev.evaluate(load(FILES[sid]))),
                                 expected)

    def test_factors_vary_independently(self):
        # availability factor moves ONLY the available finding
        for use in ("U1", "U2"):
            early = labels(ev.evaluate(load(FILES["F-EARLY-" + use])))
            late = labels(ev.evaluate(load(FILES["F-LATE-" + use])))
            self.assertNotEqual(early["available"], late["available"])
            for fact in ("effective", "received", "enforced", "grade"):
                self.assertEqual(early[fact], late[fact])
        # use factor moves ONLY the enforced finding
        for avail in ("EARLY", "LATE"):
            u1 = labels(ev.evaluate(load(FILES["F-%s-U1" % avail])))
            u2 = labels(ev.evaluate(load(FILES["F-%s-U2" % avail])))
            for fact in ("effective", "received", "available"):
                self.assertEqual(u1[fact], u2[fact])
            self.assertNotEqual(u1["enforced"], u2["enforced"])

    def test_availability_consistency_grading(self):
        cases = {"F-EARLY-U1": "CONSISTENT", "F-EARLY-U2": "CONSISTENT",
                 "F-LATE-U1": "CONSISTENT", "F-LATE-U2": "INCONSISTENT"}
        for sid, expected in cases.items():
            with self.subTest(case=sid):
                result = ev.evaluate(load(FILES[sid]))
                self.assertEqual(
                    result["findings"]["enforced"]
                    ["availability_consistency"], expected)

    def test_findings_are_witnessed_not_actual(self):
        # no completeness assertions are in evidence, so no finding
        # may be promoted to highest-actually
        for sid in EXPECTED:
            with self.subTest(case=sid):
                result = ev.evaluate(load(FILES[sid]))
                for fact in ("effective", "received", "available"):
                    self.assertIsNone(
                        result["findings"][fact]["highest_actually"])
                    self.assertFalse(
                        result["findings"][fact]["completeness_valid"])

    def test_results_carry_validation_report(self):
        result = ev.evaluate(load("f_early_u1.json"))
        report = result["integrity_validation"]
        self.assertTrue(report["validated"])
        self.assertTrue(report["record_digests_verified"])
        self.assertTrue(report["receipt_hashes_verified"])
        self.assertEqual(report["join_inconsistent_evidence"], [])


class TestHeldConstantEvidence(unittest.TestCase):
    def setUp(self):
        self.fx = {sid: load(name) for sid, name in FILES.items()}

    def test_issuer_history_identical(self):
        blobs = {canonical_json(f["authorization_history"])
                 for f in self.fx.values()}
        self.assertEqual(len(blobs), 1)

    def test_receipt_statements_identical(self):
        blobs = {canonical_json(f["receipt_statements"])
                 for f in self.fx.values()}
        self.assertEqual(len(blobs), 1)

    def test_rev1_availability_statement_identical(self):
        blobs = {canonical_json(f["availability_statements"][0])
                 for f in self.fx.values()}
        self.assertEqual(len(blobs), 1)

    def test_rev2_availability_differs_only_in_available_at(self):
        stmts = {sid: f["availability_statements"][1]
                 for sid, f in self.fx.items()}
        for sid in ("F-EARLY-U1", "F-EARLY-U2"):
            self.assertEqual(stmts[sid]["available_at"],
                             "2027-03-10T10:02:00Z")
        for sid in ("F-LATE-U1", "F-LATE-U2"):
            self.assertEqual(stmts[sid]["available_at"],
                             "2027-03-10T10:20:00Z")
        a = dict(stmts["F-EARLY-U1"])
        b = dict(stmts["F-LATE-U1"])
        for s in (a, b):
            s.pop("available_at")
            s.pop("digest")
        self.assertEqual(a, b)

    def test_receipts_identical_within_use_row(self):
        self.assertEqual(self.fx["F-EARLY-U1"]["execution_receipts"],
                         self.fx["F-LATE-U1"]["execution_receipts"])
        self.assertEqual(self.fx["F-EARLY-U2"]["execution_receipts"],
                         self.fx["F-LATE-U2"]["execution_receipts"])

    def test_payloads_differ_only_in_use_claim(self):
        payloads = {sid: receipt_payload(f["execution_receipts"][0])
                    for sid, f in self.fx.items()}
        stripped = {}
        for sid, p in payloads.items():
            q = dict(p)
            claim = q.pop("enforced_revision")
            stripped[sid] = q
            self.assertEqual(claim["revision_id"],
                             1 if sid.endswith("U1") else 2)
        self.assertEqual(len({canonical_json(q)
                              for q in stripped.values()}), 1)
        # and the derived commitments follow the claim
        hashes = {sid: f["execution_receipts"][0]["output_hash"]
                  for sid, f in self.fx.items()}
        self.assertEqual(hashes["F-EARLY-U1"], hashes["F-LATE-U1"])
        self.assertEqual(hashes["F-EARLY-U2"], hashes["F-LATE-U2"])
        self.assertNotEqual(hashes["F-EARLY-U1"], hashes["F-EARLY-U2"])


class TestBuilderDeterminism(unittest.TestCase):
    def test_no_destination_confound(self):
        # both revisions permit destination A and the booking is to
        # A, so no history may carry a destination-mismatch signal:
        # destination is not a variable in this design
        for sid in EXPECTED:
            with self.subTest(case=sid):
                result = ev.evaluate(load(FILES[sid]))
                codes = [c["code"] for c in result["conflicts"]]
                self.assertNotIn("ENFORCED_DESTINATION_MISMATCH", codes)
                self.assertEqual(
                    result["findings"]["effective"]["destination"],
                    "ACCTREF-SYN-A")

    def test_checked_in_fixtures_match_builder(self):
        files = bf.build_all()
        self.assertEqual(len(files), 25)
        for rel, fx in files.items():
            with self.subTest(file=rel):
                self.assertEqual((ROOT / rel).read_text(),
                                 bf.serialize(fx))

    def test_evaluation_deterministic(self):
        fx = load("f_late_u2.json")
        first = json.dumps(ev.evaluate(fx), sort_keys=True)
        second = json.dumps(ev.evaluate(fx), sort_keys=True)
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
