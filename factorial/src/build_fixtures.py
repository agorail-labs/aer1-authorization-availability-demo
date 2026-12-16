#!/usr/bin/env python3
"""Deterministic fixture builder for the factorial demonstration.

Builds four histories of one synthetic payment scenario family and
the removal / tampering control variants, and writes them under
fixtures/ (histories) and fixtures/controls/ (controls).

Held constant across all four histories (byte-identical evidence):
the issuer authorization history (revision 1 -> destination A,
effective 2027-03-01; revision 2 -> destination A, effective
2027-03-10T10:04), the receipt statements (revision 2 received by
the enforcing service 2027-03-10T09:58), the revision-1
availability statement, and the booking itself (2027-03-10T10:05,
to destination A).

Both revisions permit the SAME destination (A): destination is
therefore not a variable in this design, and no destination
consistency signal can confound the availability x use
interaction. (An earlier candidate let revision 2 authorize a
different destination than the booking; the resulting mismatch
signal fired on every use-2 history regardless of either factor
and was removed as a confound.)

Varied independently:
  * Factor 1 -- the revision-2 availability statement's available_at
    at the decision point: EARLY 2027-03-10T10:02 (before the
    booking) vs LATE 2027-03-10T10:20 (after it). The statement is
    retrospective in both: issued 2027-03-11.
  * Factor 2 -- the revision-use claim committed in the execution
    receipt's canonical payload (the identity triple under
    `enforced_revision`, an application convention): revision 1 vs
    revision 2. The four receipts differ ONLY in that claim and in
    the commitments derived from it; within one use row the two
    receipts are byte-identical.

Usage: python3 src/build_fixtures.py [--check]
  default: (re)write the fixture files.
  --check: build in memory and verify the checked-in files match
           byte-for-byte; write nothing.
"""
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import build_receipt, identity_triple, with_digest
import controls as ctl

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent

AUTH_ID = "AUTH-SIM-201"
DEST_A = "ACCTREF-SYN-A"
DEST_B = "ACCTREF-SYN-B"
RECEIPT_ID = "3fa85f64-5717-4562-b3fc-2c963f66afa6"
BOOKED_AT = "2027-03-10T10:05:00Z"
EARLY = "2027-03-10T10:02:00Z"
LATE = "2027-03-10T10:20:00Z"
RETRO_ISSUED = "2027-03-11T09:00:00Z"
UNAUTH = "unsigned [SIM: digest only, not a signature]"


def issuer_history():
    return [
        with_digest({
            "authorization_id": AUTH_ID,
            "revision_id": 1,
            "destination": {"value": DEST_A},
            "effective_at": "2027-03-01T00:00:00Z",
            "time_evidence_ref": None,
        }),
        with_digest({
            "authorization_id": AUTH_ID,
            "revision_id": 2,
            "destination": {"value": DEST_A},
            "effective_at": "2027-03-10T10:04:00Z",
            "time_evidence_ref": None,
        }),
    ]


def _triple(history, revision_id):
    rec = [r for r in history if r["revision_id"] == revision_id][0]
    return identity_triple(rec)


def receipt_statements(history):
    out = []
    for rev, received in ((1, "2027-03-01T00:10:00Z"),
                          (2, "2027-03-10T09:58:00Z")):
        out.append(with_digest({
            "statement_type": "ReceiptStatement",
            "authorization_id": AUTH_ID,
            "revision_id": rev,
            "revision_digest": _triple(history, rev)["revision_digest"],
            "received_at": received,
            "issued_at": received,
            "asserted_by": "enforcement-service",
            "receiving_service": "enforcement-service",
            "authentication": UNAUTH,
            "evidence_source": "receiving-service statement [SIM]",
            "time_evidence_ref": None,
        }))
    return out


def availability_statements(history, rev2_available_at):
    rev1 = with_digest({
        "statement_type": "AvailabilityStatement",
        "authorization_id": AUTH_ID,
        "revision_id": 1,
        "revision_digest": _triple(history, 1)["revision_digest"],
        "available_at": "2027-03-01T00:20:00Z",
        "issued_at": "2027-03-01T00:20:00Z",
        "asserted_by": "decision-point-platform",
        "asserting_service": "decision-point-platform",
        "enforcement_point": "EP-1",
        "delivery_route": "via_receiving_service",
        "authentication": UNAUTH,
        "evidence_source": "decision-point statement [SIM]",
        "time_evidence_ref": None,
    })
    rev2 = with_digest({
        "statement_type": "AvailabilityStatement",
        "authorization_id": AUTH_ID,
        "revision_id": 2,
        "revision_digest": _triple(history, 2)["revision_digest"],
        "available_at": rev2_available_at,
        "issued_at": RETRO_ISSUED,
        "asserted_by": "decision-point-platform",
        "asserting_service": "decision-point-platform",
        "enforcement_point": "EP-1",
        "delivery_route": "via_receiving_service",
        "authentication": UNAUTH,
        "evidence_source": "decision-point statement [SIM]",
        "time_evidence_ref": None,
    })
    return [rev1, rev2]


def history(scenario_id, availability, use_rev):
    hist = issuer_history()
    avail_at = EARLY if availability == "EARLY" else LATE
    receipt = build_receipt(
        receipt_id=RECEIPT_ID, created_at=BOOKED_AT, booked_at=BOOKED_AT,
        booked_destination=DEST_A, execution_id="exec-factorial",
        enforced_triple=_triple(hist, use_rev), enforcement_point="EP-1",
        enforcing_service="enforcement-service")
    return {
        "scenario_id": scenario_id,
        "scenario": ("rev2 available at the decision point %s "
                     "(retrospective statement, issued %s); reported "
                     "use: revision %d; booking to %s"
                     % (avail_at[11:16], RETRO_ISSUED[:10], use_rev,
                        DEST_A)),
        "authorization_id": AUTH_ID,
        "factors": {"availability_of_rev2": availability,
                    "reported_use": use_rev},
        "authorization_history": hist,
        "receipt_statements": receipt_statements(hist),
        "availability_statements": availability_statements(hist, avail_at),
        "enforcement_points": {"EP-1": {"platform":
                                        "decision-point-platform"}},
        "execution_receipts": [receipt],
    }


HISTORIES = [
    ("F-EARLY-U1", "f_early_u1", "EARLY", 1),
    ("F-EARLY-U2", "f_early_u2", "EARLY", 2),
    ("F-LATE-U1", "f_late_u1", "LATE", 1),
    ("F-LATE-U2", "f_late_u2", "LATE", 2),
]

REMOVALS = [
    ("R1", ctl.remove_availability,
     "all availability statements removed"),
    ("R2", ctl.remove_receipts,
     "all receipt statements removed"),
    ("R3", ctl.truncate_history,
     "issuer history truncated to revision 1"),
    ("R4", ctl.strip_use_claim,
     "use claim stripped from the committed payload (commitments "
     "honestly recomputed)"),
]


def build_all():
    """{relative_path: fixture_dict} for every fixture file."""
    files = {}
    built = {}
    for sid, slug, availability, use_rev in HISTORIES:
        fx = history(sid, availability, use_rev)
        built[sid] = fx
        files["fixtures/%s.json" % slug] = fx
    slug_of = {sid: slug for sid, slug, _, _ in HISTORIES}
    for sid, slug, _, _ in HISTORIES:
        for tag, fn, desc in REMOVALS:
            fx = fn(built[sid])
            fx["scenario_id"] = "%s-%s" % (sid, tag)
            fx["scenario"] = "control %s on %s: %s" % (tag, sid, desc)
            fx["control_kind"] = "removal"
            fx["control"] = desc
            fx["base_scenario_id"] = sid
            files["fixtures/controls/%s_%s.json"
                  % (tag.lower(), slug)] = fx
    hist = issuer_history()
    t1 = ctl.tamper_payload_claim(built["F-EARLY-U1"],
                                  _triple(hist, 2))
    t1["scenario_id"] = "T1-TAMPERED-PAYLOAD"
    t1["scenario"] = ("tamper control on F-EARLY-U1: the payload's use "
                      "claim was edited to revision 2 WITHOUT "
                      "recomputing the receipt's commitments")
    t1["control_kind"] = "tamper"
    t1["control"] = ("payload use claim edited; output_hash and "
                     "metadata_hash left stale")
    t1["base_scenario_id"] = "F-EARLY-U1"
    files["fixtures/controls/t1_tampered_payload.json"] = t1
    t2 = ctl.retime_availability(built["F-EARLY-U1"], 2, LATE)
    t2["scenario_id"] = "T2-RETIMED-AVAILABILITY"
    t2["scenario"] = ("tamper control on F-EARLY-U1: the revision-2 "
                      "availability statement's available_at was "
                      "edited 10:02 -> 10:20 and its digest honestly "
                      "recomputed")
    t2["control_kind"] = "tamper"
    t2["control"] = ("availability statement retimed, digest "
                     "recomputed; statement remains an unsigned "
                     "assertion by its named observer")
    t2["base_scenario_id"] = "F-EARLY-U1"
    files["fixtures/controls/t2_retimed_availability.json"] = t2
    a, b = ctl.swap_availability(built["F-EARLY-U1"], built["F-LATE-U1"])
    for fx, sid, base in (
            (a, "T3-EARLY-WITH-LATE-AVAILABILITY", "F-EARLY-U1"),
            (b, "T3-LATE-WITH-EARLY-AVAILABILITY", "F-LATE-U1")):
        fx["scenario_id"] = sid
        fx["scenario"] = ("tamper control on %s: its availability "
                          "statements were exchanged with the other "
                          "history's" % base)
        fx["control_kind"] = "tamper"
        fx["control"] = "availability statement sets swapped"
        fx["base_scenario_id"] = base
        files["fixtures/controls/%s.json"
              % sid.lower().replace("-", "_")] = fx
    c5 = ctl.add_conflicting_availability(built["F-EARLY-U1"], 2, LATE)
    c5["scenario_id"] = "C5-CONFLICTING-AVAILABILITY-ONSETS"
    c5["scenario"] = ("consistency control on F-EARLY-U1: a second "
                      "availability statement for revision 2 "
                      "asserts first availability from 10:20, "
                      "conflicting with the 10:02 onset already in "
                      "evidence (both digests honestly computed)")
    c5["control_kind"] = "consistency"
    c5["control"] = ("two availability statements for revision 2 at "
                     "the same decision point assert different "
                     "first-availability onsets")
    c5["base_scenario_id"] = "F-EARLY-U1"
    files["fixtures/controls/c5_conflicting_availability_onsets.json"] = c5
    return files


def serialize(fixture):
    return json.dumps(fixture, indent=2, sort_keys=True) + "\n"


def main():
    check = "--check" in sys.argv
    files = build_all()
    mismatches = []
    for rel, fx in sorted(files.items()):
        path = ROOT / rel
        data = serialize(fx)
        if check:
            if not path.exists() or path.read_text() != data:
                mismatches.append(rel)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(data)
    if check:
        if mismatches:
            print("fixtures OUT OF DATE: %s" % mismatches)
            return 1
        print("fixtures: %d files byte-identical to builder output"
              % len(files))
        return 0
    print("fixtures: wrote %d files" % len(files))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
