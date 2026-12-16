#!/usr/bin/env python3
"""Control transforms for the factorial demonstration.

Each transform takes a history fixture and returns a NEW fixture
dict (the input is not mutated). The builder (build_fixtures.py)
uses these to generate the checked-in control fixtures; the tests
use the same functions to confirm the checked-in controls are
exactly what the transforms produce.

Removal controls (each isolates one of the four facts):

  R1 remove_availability   -- drop every availability statement.
  R2 remove_receipts       -- drop every receipt statement.
  R3 truncate_history      -- drop the issuer history beyond
                              revision 1.
  R4 strip_use_claim       -- rebuild the execution receipt with no
                              use claim in its committed payload
                              (commitments honestly recomputed).

Tamper controls:

  T1 tamper_payload_claim  -- edit the payload's use claim WITHOUT
                              recomputing the receipt's commitments:
                              the committed bytes no longer match
                              the hashes that commit to them.
  T2 retime_availability   -- edit an availability statement's
                              asserted time and recompute its digest
                              honestly: digest-valid, still an
                              unsigned assertion.
  T3 swap_availability     -- exchange the availability statement
                              sets of two histories.

Consistency control:

  C5 add_conflicting_availability -- append a second availability
                              statement for revision 2 asserting a
                              DIFFERENT first-availability onset
                              than the one already in evidence
                              (digest honestly recomputed). Under
                              the model's onset semantics (evaluator
                              rule R8) the two statements conflict
                              and both are excluded.
"""
import copy
import sys
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import (build_receipt, record_digest, receipt_payload)


def _clone(fixture):
    return copy.deepcopy(fixture)


def remove_availability(fixture):
    out = _clone(fixture)
    out["availability_statements"] = []
    return out


def remove_receipts(fixture):
    out = _clone(fixture)
    out["receipt_statements"] = []
    return out


def truncate_history(fixture):
    out = _clone(fixture)
    out["authorization_history"] = [
        r for r in out["authorization_history"]
        if r["revision_id"] == 1]
    return out


def strip_use_claim(fixture):
    out = _clone(fixture)
    old = out["execution_receipts"][0]
    p = receipt_payload(old)
    out["execution_receipts"] = [build_receipt(
        receipt_id=old["id"], created_at=old["created_at"],
        booked_at=p["booked_at"],
        booked_destination=p["booked_destination"]["value"],
        execution_id=p["execution_id"], enforced_triple=None,
        enforcement_point=p["enforcement_point"],
        enforcing_service=p["enforcing_service"],
        referenced_triple=p.get("revision_reference"))]
    out["enforcement_statements"] = []
    return out


def tamper_payload_claim(fixture, new_triple):
    """Replace the payload's use claim, leaving output_hash and
    metadata_hash exactly as they were: the canonical bytes no
    longer hash to the committed values."""
    import base64
    import json
    out = _clone(fixture)
    receipt = out["execution_receipts"][0]
    payload = receipt_payload(receipt)
    payload["enforced_revision"] = new_triple
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=True).encode("utf-8")
    receipt["canonical_bytes"] = base64.b64encode(raw).decode("ascii")
    return out


def retime_availability(fixture, revision_id, new_available_at):
    """Edit one availability statement's asserted time and recompute
    its digest honestly (the T2 control)."""
    out = _clone(fixture)
    for stmt in out["availability_statements"]:
        if stmt["revision_id"] == revision_id:
            stmt["available_at"] = new_available_at
            stmt["digest"] = record_digest(stmt)
    return out


def swap_availability(fixture_a, fixture_b):
    """Return (a', b') with the two availability statement sets
    exchanged; everything else untouched."""
    a = _clone(fixture_a)
    b = _clone(fixture_b)
    a["availability_statements"] = copy.deepcopy(
        fixture_b["availability_statements"])
    b["availability_statements"] = copy.deepcopy(
        fixture_a["availability_statements"])
    return a, b


def add_conflicting_availability(fixture, revision_id, other_onset):
    """Append a second availability statement for `revision_id`
    asserting first availability from `other_onset` -- a different
    onset than the statement already in evidence -- with its digest
    honestly recomputed. The two statements are individually valid;
    together they conflict under onset semantics (rule R8)."""
    out = _clone(fixture)
    base = [s for s in out["availability_statements"]
            if s["revision_id"] == revision_id][0]
    extra = copy.deepcopy(base)
    extra["available_at"] = other_onset
    extra["digest"] = record_digest(extra)
    out["availability_statements"].append(extra)
    return out
