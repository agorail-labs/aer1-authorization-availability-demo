"""Integrity-gate regressions for the evaluator's entry points.

The gate's contract: no findings are derived from evidence whose
integrity has not been validated. A content edit whose digest was
NOT recomputed must raise EvidenceIntegrityError on EVERY entry
path -- the ordinary entry point and the ablation entry point
alike, including ablations whose transformation would recompute
the edited record's digest or drop the edited family entirely
(either would otherwise launder the failure). Edits whose digests
WERE honestly recomputed are not integrity failures: they are
handled by the join, which excludes the inconsistent statement and
reports the exclusion in the result's validation report.
"""
import copy
import json
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "src"))

import evaluator as ev  # noqa: E402
from common import anchored_ref, record_digest  # noqa: E402

FIXTURES = ROOT / "fixtures"


def load(name):
    return json.loads((FIXTURES / name).read_text())


class TestStaleEditRejectedOnAllPaths(unittest.TestCase):
    """A receipt statement's asserted time is edited and its digest
    deliberately left stale."""

    def _stale(self):
        x = load("f_late_u1.json")
        x["receipt_statements"][-1]["received_at"] = \
            "2027-03-10T09:50:00Z"  # digest NOT recomputed
        return x

    def test_ordinary_entry_rejects(self):
        with self.assertRaises(ev.EvidenceIntegrityError):
            ev.evaluate(self._stale())

    def test_anchor_removal_ablation_rejects(self):
        # this ablation recomputes the digest of every statement it
        # touches; it must still validate the supplied input first
        with self.assertRaises(ev.EvidenceIntegrityError):
            ev.evaluate_with_ablation(self._stale(),
                                      "time_evidence_ref")

    def test_family_removal_ablation_rejects(self):
        # dropping the edited family must not launder the failure
        with self.assertRaises(ev.EvidenceIntegrityError):
            ev.evaluate_with_ablation(self._stale(),
                                      "receipt_statements")

    def test_unedited_ablations_still_work(self):
        x = load("f_late_u1.json")
        self.assertEqual(ev.evaluate(x)["received_rev"], "2")
        self.assertEqual(
            ev.evaluate_with_ablation(x, "receipt_statements")
            ["received_rev"], "INDETERMINATE")
        self.assertEqual(
            ev.evaluate_with_ablation(x, "availability_statements")
            ["available_rev"], "INDETERMINATE")


class TestUnrecomputedEditsRaise(unittest.TestCase):
    def test_availability_content_edit(self):
        f = load("f_early_u1.json")
        f["availability_statements"][1]["available_at"] = \
            "2027-03-10T09:00:00Z"  # digest left stale
        with self.assertRaises(ev.EvidenceIntegrityError):
            ev.evaluate(f)

    def test_history_content_edit(self):
        f = load("f_early_u1.json")
        f["authorization_history"][1]["effective_at"] = \
            "2027-03-10T11:00:00Z"  # digest left stale
        with self.assertRaises(ev.EvidenceIntegrityError):
            ev.evaluate(f)

    def test_receipt_bytes_edit(self):
        f = load("f_early_u1.json")
        f["execution_receipts"][0]["canonical_bytes"] = "e30="
        with self.assertRaises(ev.EvidenceIntegrityError):
            ev.evaluate(f)


class TestHonestlyRecomputedMutationsAreFlaggedNotRaised(unittest.TestCase):
    def test_identity_mutation_flagged_and_excluded(self):
        f = load("f_early_u1.json")
        s = f["availability_statements"][1]
        s["authorization_id"] = "other"
        s["digest"] = record_digest(s)  # honestly recomputed
        result = ev.evaluate(f)
        flagged = [i for i in result["integrity_validation"]
                   ["join_inconsistent_evidence"]
                   if i["family"] == "availability_statements"]
        self.assertEqual(len(flagged), 1)
        # with the rev-2 statement excluded, availability falls back
        # to the witnessed revision 1
        self.assertEqual(result["available_rev"], "1")
        self.assertIsNone(result["findings"]["available"]
                          ["highest_actually"])

    def test_conflicting_duplicate_order_independent(self):
        base = load("f_early_u1.json")
        dup = copy.deepcopy(base["authorization_history"][1])
        dup["destination"]["value"] = "ACCTREF-SYN-C"
        dup["digest"] = record_digest(dup)
        for position in (1, 2):
            with self.subTest(position=position):
                g = copy.deepcopy(base)
                g["authorization_history"].insert(position, dup)
                # each record's digest is individually valid;
                # uniqueness is not a digest property, so the gate
                # reports the conflict instead of raising
                self.assertTrue(ev.verify_fixture_digests(g))
                result = ev.evaluate(g)
                self.assertIn(2, result["integrity_validation"]
                              ["conflicted_revisions"])
                self.assertEqual(result["available_rev"], "1")
                self.assertEqual(result["received_rev"], "1")

    def test_empty_interval_flagged(self):
        f = load("f_late_u1.json")
        s = f["receipt_statements"][-1]
        # an existence bound (09:50) earlier than the earliest
        # possible receipt instant (09:58 - 30s): the interval is
        # empty and the statement is inconsistent, not informative
        s["time_evidence_ref"] = anchored_ref("2027-03-10T09:50:00Z")
        s["digest"] = record_digest(s)
        result = ev.evaluate(f)
        flagged = [i for i in result["integrity_validation"]
                   ["join_inconsistent_evidence"]
                   if "empty interval" in i["reason"]]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(result["received_rev"], "1")


if __name__ == "__main__":
    unittest.main()
