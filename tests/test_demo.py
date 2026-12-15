#!/usr/bin/env python3
"""Regression tests for the AER-1 Authorization Availability
Demonstration. Python 3 standard library only, offline.

Run:  python3 -m unittest discover -s tests -v
"""
import base64
import hashlib
import json
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import run_standalone as demo  # noqa: E402


def load(name):
    return json.loads((ROOT / name).read_text())


def record_digest(record):
    """Study-assumption digest [SIM]: SHA-256 over canonical JSON
    (UTF-8, keys sorted, separators (',', ':'), no whitespace) of the
    record excluding its own `digest` field."""
    body = {k: v for k, v in record.items() if k != "digest"}
    return "sha256:" + hashlib.sha256(demo.canon(body)).hexdigest()


class TestFixtures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a = load("s4a.json")
        cls.b = load("s4b.json")

    def test_fixtures_are_synthetic(self):
        for fx in (self.a, self.b):
            self.assertTrue(fx["synthetic"])

    def test_authorization_record_digests_recompute(self):
        for fx in (self.a, self.b):
            for rec in fx["authorization_history"]:
                self.assertEqual(rec["digest"], record_digest(rec))

    def test_held_attestation_digests_recompute(self):
        for fx in (self.a, self.b):
            held = fx["held_attestation"]
            self.assertEqual(held["digest"], record_digest(held))

    def test_receipt_output_hash_recomputes(self):
        for fx in (self.a, self.b):
            receipt = fx["execution_receipts"][0]
            raw = base64.b64decode(receipt["canonical_bytes"])
            self.assertEqual(receipt["output_hash"],
                             "sha256:" + hashlib.sha256(raw).hexdigest())


class TestPairIdentity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a = load("s4a.json")
        cls.b = load("s4b.json")

    def test_receipts_byte_identical(self):
        ra = demo.canon(self.a["execution_receipts"][0])
        rb = demo.canon(self.b["execution_receipts"][0])
        self.assertEqual(ra, rb)
        self.assertEqual(self.a["execution_receipts"][0]["canonical_bytes"],
                         self.b["execution_receipts"][0]["canonical_bytes"])
        self.assertEqual(self.a["execution_receipts"][0]["output_hash"],
                         self.b["execution_receipts"][0]["output_hash"])
        self.assertEqual(self.a["execution_receipts"][0]["metadata_hash"],
                         self.b["execution_receipts"][0]["metadata_hash"])

    def test_issuer_histories_identical(self):
        self.assertEqual(self.a["authorization_history"],
                         self.b["authorization_history"])

    def test_pair_differs_only_in_rev2_held_from(self):
        ha = {e["revision"]: e["held_from"]
              for e in self.a["held_attestation"]["revisions_on_file"]}
        hb = {e["revision"]: e["held_from"]
              for e in self.b["held_attestation"]["revisions_on_file"]}
        self.assertEqual(ha[1], hb[1])
        self.assertEqual(ha[2], "2027-01-10T10:20:00Z")
        self.assertEqual(hb[2], "2027-01-10T10:02:00Z")


class TestBookingAndFindings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a = load("s4a.json")
        cls.b = load("s4b.json")

    def test_booking_instant_is_payload_derived(self):
        for fx in (self.a, self.b):
            self.assertNotIn("booking_at", fx)
            t, payload = demo.booking_instant(fx)
            self.assertEqual(t, "2027-01-10T10:05:00Z")
            self.assertEqual(payload["booked_at"], t)
            self.assertEqual(payload["booked_destination"]["value"],
                             "ACCTREF-SYN-B")

    def test_disagreeing_duplicate_booking_time_rejected(self):
        fx = json.loads(json.dumps(self.a))
        fx["booking_at"] = "2027-01-10T10:06:00Z"
        with self.assertRaises(ValueError):
            demo.booking_instant(fx)

    def test_issuer_effective_identical_in_both(self):
        for fx in (self.a, self.b):
            eff_txt, eff_c, _, _, _ = demo.findings(fx)
            self.assertEqual(eff_txt, "rev 2 -> ACCTREF-SYN-B")
            self.assertEqual(eff_c, "True")

    def test_locally_available_differs(self):
        _, _, loc_a, loc_ca, _ = demo.findings(self.a)
        _, _, loc_b, loc_cb, _ = demo.findings(self.b)
        self.assertEqual(loc_a, "rev 1 -> ACCTREF-SYN-A")
        self.assertEqual(loc_ca, "False")
        self.assertEqual(loc_b, "rev 2 -> ACCTREF-SYN-B")
        self.assertEqual(loc_cb, "True")


class TestRetrospectiveAttestation(unittest.TestCase):
    def test_issued_at_after_every_reported_instant(self):
        for name in ("s4a.json", "s4b.json"):
            fx = load(name)
            held = fx["held_attestation"]
            self.assertEqual(held["attestation_type"],
                             "held_revisions_retrospective")
            issued = held["issued_at"]
            reported = [e["held_from"] for e in held["revisions_on_file"]]
            reported += [r["effective_from"]
                         for r in fx["authorization_history"]]
            t, _ = demo.booking_instant(fx)
            reported.append(t)
            reported.append(fx["acceptance_at"])
            for instant in reported:
                self.assertGreater(issued, instant,
                                   "%s: issued_at %s not after %s"
                                   % (name, issued, instant))


class TestEvidenceRemoval(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a = load("s4a.json")

    def test_removal_makes_locally_available_indeterminate(self):
        eff_txt, eff_c, loc_txt, _, loc_policy = demo.findings(
            self.a, strip_held=True)
        self.assertTrue(loc_txt.startswith("INDETERMINATE"))
        self.assertEqual(loc_policy, "INDETERMINATE")
        # Issuer-effective stands on the issuer history alone.
        self.assertEqual(eff_txt, "rev 2 -> ACCTREF-SYN-B")
        self.assertEqual(eff_c, "True")


class TestScriptOutput(unittest.TestCase):
    def test_output_matches_expected_file(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "run_standalone.py")],
            capture_output=True, text=True, check=True)
        expected = (ROOT / "expected_output.txt").read_text()
        self.assertEqual(proc.stdout, expected)


if __name__ == "__main__":
    unittest.main()
