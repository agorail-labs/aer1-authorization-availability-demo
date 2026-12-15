#!/usr/bin/env python3
"""AER-1 Authorization Availability Demonstration.

Self-contained: Python 3 standard library only, no network, no
installation. Run:  python3 run_standalone.py

Two synthetic payment histories, S4-A and S4-B, share a byte-identical
AER-1-style execution receipt and an identical issuer authorization
history (rev 1 -> destination A; rev 2 -> destination B, effective
10:04, before the 10:05 booking to B). They differ in exactly one
substantive field: when rev 2 became locally available to the
enforcing party (S4-A: held from 10:20, after booking; S4-B: held
from 10:02, before booking). Watch the issuer-effective finding stay
the same while the locally available finding changes — and, in the
third run, watch the locally available finding become INDETERMINATE
when the held-revisions evidence is removed, while the
issuer-effective finding and its policy conclusion stay ESTABLISHED.

Design notes:
  * Held evidence is a RETROSPECTIVE attestation: its issued_at
    (2027-01-11) is after every instant it reports; the held_from
    values are HISTORICAL availability instants.
  * The booking instant is derived from the receipt's committed
    canonical payload (field booked_at, covered by output_hash) —
    there is no top-level booking_at in the fixtures; a disagreeing
    duplicate would be rejected as INCONSISTENT.
  * Sufficiency is per finding: the issuer-effective finding needs
    only the issuer authorization history; the locally available
    finding needs held-revisions evidence.

All data is synthetic. This demonstration is about composing two
record families; it claims no defect in either specification it
draws on, and nothing about any production system.
"""
import base64
import hashlib
import json
import pathlib

HERE = pathlib.Path(__file__).resolve().parent


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def booking_instant(fx):
    """Booking instant derived from the receipt's committed payload;
    a disagreeing top-level duplicate is rejected as INCONSISTENT."""
    payload = json.loads(base64.b64decode(
        fx["execution_receipts"][0]["canonical_bytes"]))
    derived = payload["booked_at"]
    duplicate = fx.get("booking_at")
    if duplicate is not None and duplicate != derived:
        raise ValueError("INCONSISTENT booking time: duplicate %r != "
                         "payload-derived %r" % (duplicate, derived))
    return derived, payload


def findings(fx, strip_held=False):
    if strip_held:
        fx = json.loads(json.dumps(fx))
        fx["held_attestation"] = None
    t, payload = booking_instant(fx)
    booked = payload["booked_destination"]["value"]
    revs = fx["authorization_history"]
    # Issuer-effective: held evidence is irrelevant to this finding.
    eff = max((r for r in revs if r["effective_from"] and r["effective_from"] <= t),
              key=lambda r: r["revision"], default=None)
    eff_txt = "rev %d -> %s" % (eff["revision"],
                                eff["destination_account_ref"]["value"])
    eff_c = str(eff["destination_account_ref"]["value"] == booked)
    # Locally available: needs the retrospective held attestation.
    held = fx["held_attestation"]
    if held is None:
        loc_txt, loc_c = "INDETERMINATE (no held-revisions evidence)", "n/a"
        loc_policy = "INDETERMINATE"
    else:
        assert held["attestation_type"] == "held_revisions_retrospective"
        assert all(held["issued_at"] > e["held_from"]
                   for e in held["revisions_on_file"]), \
            "retrospective attestation issued before an instant it reports"
        hm = {e["revision"]: e["held_from"] for e in held["revisions_on_file"]}
        loc = max((r for r in revs if hm.get(r["revision"], "9999") <= t
                   and r["effective_from"] <= t),
                  key=lambda r: r["revision"], default=None)
        loc_txt = "rev %d -> %s" % (loc["revision"],
                                    loc["destination_account_ref"]["value"])
        loc_c = str(loc["destination_account_ref"]["value"] == booked)
        loc_policy = "ESTABLISHED"
    return eff_txt, eff_c, loc_txt, loc_c, loc_policy


def main():
    a = json.loads((HERE / "s4a.json").read_text())
    b = json.loads((HERE / "s4b.json").read_text())
    ra, rb = canon(a["execution_receipts"][0]), canon(b["execution_receipts"][0])
    print("S4 pair — synthetic data only")
    print("receipts byte-identical:", ra == rb,
          "| receipt canonical sha256:", hashlib.sha256(ra).hexdigest())
    print("issuer authorization histories identical:",
          a["authorization_history"] == b["authorization_history"])
    t, _ = booking_instant(a)
    print("booking (derived from receipt payload): %s to ACCTREF-SYN-B; "
          "rev 2 effective 10:04" % t)
    print("held evidence: retrospective attestation issued %s, reporting "
          "historical held_from instants"
          % a["held_attestation"]["issued_at"])
    for label, fx, strip in [("S4-A  rev2 held from 10:20 (after booking)", a, False),
                             ("S4-B  rev2 held from 10:02 (before booking)", b, False),
                             ("S4-A' held evidence removed (evidence removal)", a, True)]:
        e, ec, l, lc, lp = findings(fx, strip)
        print("%s\n  issuer-effective at booking: %s (C=%s) [policy conclusion: ESTABLISHED]"
              "\n  locally available at booking: %s (C=%s) [policy conclusion: %s]"
              % (label, e, ec, l, lc, lp))
    print("Takeaway: the issuer-effective finding does not move; the locally")
    print("available finding does — and without held-revisions evidence it")
    print("alone is indeterminate, not guessed, while the issuer-effective")
    print("conclusion stays established (per-finding sufficiency). Which")
    print("finding governs is a policy choice that neither AER-1 nor the")
    print("authorization-in-force draft makes. [SIM]/[POLICY]")


if __name__ == "__main__":
    main()
