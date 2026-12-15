#!/usr/bin/env python3
"""Tests for the Pair 1 standalone example.

Run from the pair1/ folder:

    python3 -m unittest discover -s tests -v

Standard library only. No test is skipped: every check runs against
the shipped fixture, pair1.json.
"""
import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import run_pair1 as rp

PAIR = rp.load_pair()
A, B = PAIR["members"]
COMPONENTS = PAIR["shared_components"]


class TestDigests(unittest.TestCase):
    def test_all_fixture_digests_recompute(self):
        for member in (A, B):
            self.assertTrue(rp.verify_member_digests(member),
                            member["scenario_id"])

    def test_each_record_digest_recomputes_individually(self):
        for member in (A, B):
            records = list(member["authorization_history"])
            for family in rp.STATEMENT_FAMILIES:
                records.extend(member.get(family, []))
            self.assertTrue(records)
            for rec in records:
                self.assertEqual(rec["digest"], rp.record_digest(rec))

    def test_receipt_hashes_recompute(self):
        for member in (A, B):
            receipt = member["execution_receipts"][0]
            self.assertTrue(rp.receipt_hashes_ok(receipt))

    def test_payload_use_claim_joins_to_issuer_record(self):
        for member in (A, B):
            payload = rp.receipt_payload(member["execution_receipts"][0])
            claim = payload["enforced_revision"]
            history = {r["revision_id"]: r
                       for r in member["authorization_history"]}
            self.assertEqual(claim["authorization_id"],
                             member["authorization_id"])
            self.assertEqual(claim["revision_digest"],
                             history[claim["revision_id"]]["digest"])


class TestSharedEvidence(unittest.TestCase):
    def test_shared_evidence_hash_identical(self):
        ha = rp.shared_evidence_hash(A, COMPONENTS)
        hb = rp.shared_evidence_hash(B, COMPONENTS)
        self.assertEqual(ha, hb)
        self.assertEqual(
            ha,
            "sha256:9b5f00efa7421e8a5fa18a015b7666e6cc3681d73078c25"
            "cbce8edb468fa6d02")

    def test_shared_components_equal_record_by_record(self):
        for comp in COMPONENTS:
            self.assertEqual(A[comp], B[comp], comp)

    def test_only_availability_differs(self):
        labels = ("availability_statements", "scenario", "scenario_id")
        rest_a = {k: v for k, v in A.items() if k not in labels}
        rest_b = {k: v for k, v in B.items() if k not in labels}
        self.assertEqual(rest_a, rest_b)
        self.assertNotEqual(A["availability_statements"],
                            B["availability_statements"])

    def test_the_difference_is_revision2_available_at(self):
        diffs = rp.differing_availability(A, B)
        self.assertEqual(len(diffs), 1)
        rev, ta, tb = diffs[0]
        self.assertEqual(rev, 2)
        self.assertEqual(ta, "2027-01-10T10:02:00Z")
        self.assertEqual(tb, "2027-01-10T10:20:00Z")

    def test_revision1_availability_statement_identical(self):
        def rev1(member):
            return [s for s in member["availability_statements"]
                    if s["revision_id"] == 1]
        self.assertEqual(rev1(A), rev1(B))


class TestFindings(unittest.TestCase):
    def test_member_a_findings(self):
        f = rp.evaluate_member(A)["findings"]
        self.assertEqual(f, {"effective": "2", "received": "2",
                             "available": "2", "enforced": "1"})

    def test_member_b_findings(self):
        f = rp.evaluate_member(B)["findings"]
        self.assertEqual(f, {"effective": "2", "received": "2",
                             "available": "1", "enforced": "1"})

    def test_only_available_finding_differs(self):
        fa = rp.evaluate_member(A)["findings"]
        fb = rp.evaluate_member(B)["findings"]
        differing = [k for k in fa if fa[k] != fb[k]]
        self.assertEqual(differing, ["available"])

    def test_booking_facts_come_from_the_receipt_payload(self):
        for member in (A, B):
            r = rp.evaluate_member(member)
            self.assertEqual(r["booking_at"], "2027-01-10T10:05:00Z")
            self.assertEqual(r["booked_destination"], "ACCTREF-SYN-A")
            self.assertEqual(r["enforcement_point"], "EP-1")
            self.assertEqual(r["enforcing_service"], "enforcement-service")
            self.assertEqual(r["enforced_grade"], "CLAIM_OF_USE")
            self.assertEqual(r["inconsistent_evidence"], [])

    def test_findings_are_derived_not_stored(self):
        # Mutating the evidence changes the derived finding: if
        # revision 2's availability moves past the booking in member
        # A, its available finding falls to revision 1.
        mutant = copy.deepcopy(A)
        for s in mutant["availability_statements"]:
            if s["revision_id"] == 2:
                s["available_at"] = "2027-01-10T10:20:00Z"
                s["digest"] = rp.record_digest(s)
        self.assertEqual(rp.evaluate_member(mutant)["findings"]["available"],
                         "1")


class TestAblation(unittest.TestCase):
    def test_availability_removal_makes_available_indeterminate(self):
        for member in (A, B):
            r = rp.evaluate_with_availability_removed(member)
            self.assertEqual(r["findings"]["available"], "INDETERMINATE")

    def test_availability_removal_leaves_other_findings_unchanged(self):
        for member in (A, B):
            base = rp.evaluate_member(member)["findings"]
            ablated = rp.evaluate_with_availability_removed(member)["findings"]
            for key in ("effective", "received", "enforced"):
                self.assertEqual(ablated[key], base[key], key)


if __name__ == "__main__":
    unittest.main()
