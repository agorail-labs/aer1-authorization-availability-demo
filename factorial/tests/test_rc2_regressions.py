"""RC2 regression tests: the five targeted corrections.

Each test class names the defect it guards. The defects were first
reproduced against the previous candidate's evaluator (see
verification_logs/rc1_defect_reproduction.log); these tests pin the
corrected behaviour.

  Correction 2 -- availability statements assert FIRST availability
    (onset). Same onset twice: agreement. Different onsets for one
    (revision, decision point): CONFLICTING_AVAILABILITY_ONSETS,
    all conflicting statements excluded, order-independent.
  Correction 3 -- a statement issued BEFORE the event time it
    reports is rejected as inconsistent evidence (digest honestly
    recomputed; the rejection is temporal).
  Correction 4 -- the single-booking evaluator rejects any receipt
    count other than exactly one, and validates EVERY receipt.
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
from common import record_digest, receipt_hashes_ok  # noqa: E402
import controls as ctl  # noqa: E402

FIXTURES = ROOT / "fixtures"
CONTROLS = FIXTURES / "controls"
EARLY = "2027-03-10T10:02:00Z"
LATE = "2027-03-10T10:20:00Z"


def load(name):
    return json.loads((FIXTURES / name).read_text())


def facts(result):
    return (result["effective_rev"], result["received_rev"],
            result["available_rev"], result["enforced_rev"],
            result["enforced_grade"])


class TestConflictingAvailabilityOnsets(unittest.TestCase):
    def test_checked_in_c5_fixture(self):
        fx = json.loads(
            (CONTROLS / "c5_conflicting_availability_onsets.json")
            .read_text())
        # both statements are individually digest-valid
        self.assertTrue(ev.verify_fixture_digests(fx))
        result = ev.evaluate(fx)
        # both rev-2 statements excluded; availability falls back
        # to the witnessed revision 1; the other facts stand
        self.assertEqual(facts(result),
                         ("2", "2", "1", "1", "CLAIM_OF_USE"))
        flagged = [i for i in result["inconsistent_evidence"]
                   if "CONFLICTING_AVAILABILITY_ONSETS"
                   in i["reason"]]
        self.assertEqual(len(flagged), 2)
        self.assertTrue(all(
            i["family"] == "availability_statements" for i in flagged))
        # the conflict is also visible in the pre-findings report
        flagged_gate = [i for i in result["integrity_validation"]
                        ["join_inconsistent_evidence"]
                        if "CONFLICTING_AVAILABILITY_ONSETS"
                        in i["reason"]]
        self.assertEqual(len(flagged_gate), 2)
        # revision 2 is unwitnessed for availability, not "available"
        self.assertIn(2, result["findings"]["available"]
                      ["unwitnessed_revisions"])

    def test_agreeing_onsets_are_retained(self):
        # a second statement asserting the SAME onset (issued at a
        # different time) corroborates; the finding is unchanged
        fx = load("f_early_u1.json")
        extra = copy.deepcopy(fx["availability_statements"][1])
        extra["issued_at"] = "2027-03-12T09:00:00Z"
        extra["digest"] = record_digest(extra)
        fx["availability_statements"].append(extra)
        result = ev.evaluate(fx)
        self.assertEqual(facts(result),
                         ("2", "2", "2", "1", "CLAIM_OF_USE"))
        self.assertEqual(
            [i for i in result["inconsistent_evidence"]
             if "CONFLICTING" in i["reason"]], [])

    def test_conflict_is_order_independent(self):
        base = load("f_early_u1.json")
        conflicted = ctl.add_conflicting_availability(base, 2, LATE)
        outcomes = []
        for order in ("as_built", "reversed"):
            fx = copy.deepcopy(conflicted)
            if order == "reversed":
                fx["availability_statements"] = list(
                    reversed(fx["availability_statements"]))
            result = ev.evaluate(fx)
            outcomes.append((
                facts(result),
                len([i for i in result["inconsistent_evidence"]
                     if "CONFLICTING_AVAILABILITY_ONSETS"
                     in i["reason"]])))
        self.assertEqual(outcomes[0], outcomes[1])
        self.assertEqual(outcomes[0][0],
                         ("2", "2", "1", "1", "CLAIM_OF_USE"))
        self.assertEqual(outcomes[0][1], 2)

    def test_transform_matches_checked_in_fixture(self):
        built = ctl.add_conflicting_availability(
            load("f_early_u1.json"), 2, LATE)
        checked = json.loads(
            (CONTROLS / "c5_conflicting_availability_onsets.json")
            .read_text())
        self.assertEqual(built["availability_statements"],
                         checked["availability_statements"])


class TestIssuedBeforeEventRejected(unittest.TestCase):
    def test_availability_issued_before_available_at(self):
        # the reviewer's mutation: the retrospective rev-2
        # availability statement re-issued BEFORE the availability
        # it reports, digest honestly recomputed
        fx = load("f_early_u1.json")
        s = fx["availability_statements"][1]
        s["issued_at"] = "2027-03-10T09:00:00Z"  # available_at 10:02
        s["digest"] = record_digest(s)
        self.assertTrue(ev.verify_fixture_digests(fx))
        result = ev.evaluate(fx)
        flagged = [i for i in result["inconsistent_evidence"]
                   if i["family"] == "availability_statements"
                   and "precedes" in i["reason"]]
        self.assertEqual(len(flagged), 1)
        # excluded: availability falls back to revision 1; the
        # other facts are untouched
        self.assertEqual(facts(result),
                         ("2", "2", "1", "1", "CLAIM_OF_USE"))

    def test_receipt_issued_before_received_at(self):
        fx = load("f_early_u1.json")
        s = fx["receipt_statements"][-1]
        s["issued_at"] = "2027-03-10T09:00:00Z"  # received_at 09:58
        s["digest"] = record_digest(s)
        self.assertTrue(ev.verify_fixture_digests(fx))
        result = ev.evaluate(fx)
        flagged = [i for i in result["inconsistent_evidence"]
                   if i["family"] == "receipt_statements"
                   and "precedes" in i["reason"]]
        self.assertEqual(len(flagged), 1)
        # revision 2 unwitnessed for receipt; revision 1 stands
        self.assertEqual(result["received_rev"], "1")
        self.assertEqual(result["available_rev"], "2")

    def test_issuance_at_or_after_event_is_accepted(self):
        # the unmutated fixtures already exercise issued == event
        # (receipt statements, rev-1 availability) and issued >
        # event (retrospective rev-2 availability)
        result = ev.evaluate(load("f_late_u2.json"))
        self.assertEqual(result["inconsistent_evidence"], [])
        self.assertEqual(facts(result),
                         ("2", "2", "1", "2", "CLAIM_OF_USE"))


class TestReceiptCountGate(unittest.TestCase):
    def test_valid_plus_tampered_second_receipt_rejected(self):
        t1 = json.loads((CONTROLS / "t1_tampered_payload.json")
                        .read_text())
        tampered = t1["execution_receipts"][0]
        self.assertFalse(receipt_hashes_ok(tampered))
        fx = load("f_early_u1.json")
        fx["execution_receipts"].append(copy.deepcopy(tampered))
        with self.assertRaises(ev.EvidenceIntegrityError):
            ev.evaluate(fx)

    def test_two_valid_receipts_rejected_as_out_of_model(self):
        fx = load("f_early_u1.json")
        fx["execution_receipts"].append(
            copy.deepcopy(fx["execution_receipts"][0]))
        # both receipts are individually valid...
        self.assertTrue(all(receipt_hashes_ok(r)
                            for r in fx["execution_receipts"]))
        # ...but the model evaluates one booking: exactly one
        # execution receipt is in scope
        with self.assertRaises(ev.EvidenceIntegrityError):
            ev.evaluate(fx)

    def test_tampered_first_receipt_still_rejected(self):
        t1 = json.loads((CONTROLS / "t1_tampered_payload.json")
                        .read_text())
        with self.assertRaises(ev.EvidenceIntegrityError):
            ev.evaluate(t1)

    def test_zero_receipts_rejected_as_before(self):
        fx = load("f_early_u1.json")
        fx["execution_receipts"] = []
        with self.assertRaises(ev.EvidenceIntegrityError):
            ev.evaluate(fx)


if __name__ == "__main__":
    unittest.main()
