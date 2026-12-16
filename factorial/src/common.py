"""Shared helpers for the factorial availability x reported-use
demonstration package.

Python 3 standard library only, offline, deterministic.

Design properties embodied here:

  * Identity is a TRIPLE -- (authorization_id, revision_id,
    revision_digest) -- carried identically by the issuer history, by
    every statement, and (as an application convention) inside the
    execution receipt's committed canonical payload, where it serves
    as the explicit claim of revision use.
  * Timing is TWO separate questions:
      - EVENT-time uncertainty: an asserted event time t is read as
        the interval [t - eps, t + eps] with eps = 30 s
        (ASSERTED_EPS_SECONDS) [SIM]. A time anchor does NOT narrow
        this eps: an RFC 3161-style token binds a digest (message
        imprint) to a timestamp; an accepted conservative
        existence-by upper bound accounts for timestamp accuracy.
        This simulation supplies that bound, not a raw genTime or
        verified timestamp token. It says nothing about whether the
        event time asserted inside the data is accurate.
      - EXISTENCE [SIM]: an assumed independently anchored
        statement is treated as having existed by anchored_at, a
        supplied conservative upper bound. No anchor is verified. Only when a statement was also
        issued contemporaneously with the event it reports
        (issued_at within eps of the asserted event time) does the
        existence bound cut the event interval's upper tail:
        event <= min(t + eps, anchored_at). The narrowing comes from
        the existence bound plus asserted contemporaneity, never from
        the anchor "improving" the event clock.
      - EMPTY INTERVALS: when the anchored existence bound precedes
        the earliest possible event instant, the event interval is
        empty; the evaluator treats such a statement as inconsistent
        evidence, never as information (see interval_is_empty).
  * Digests: canonical JSON = UTF-8, sorted keys, separators
    (',', ':'), no whitespace; digest = "sha256:" + hex of the
    canonical JSON of a record excluding its own `digest` field.
    [SIM] study assumption, not a requirement of any specification.
    A digest is tamper-evidence over content ONLY; it is NOT a
    signature and authenticates nobody.
  * Availability semantics: an availability statement asserts
    FIRST availability (onset) -- the revision was available to the
    named decision point FROM its `available_at` (the -01 model's
    wording). It is not a mere observation that the revision was
    available at that time with onset unknown. Statements for one
    (revision, decision point) asserting different onsets conflict;
    see evaluator design rule R8. And a statement reporting a past
    event cannot be issued before that event; see rule R9.
  * The booking instant is derived from the execution receipt's
    committed canonical payload (field `booked_at`, committed under
    `output_hash` / `metadata_hash`).
"""
import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone

ASSERTED_EPS_SECONDS = 30


def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def record_digest(record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "digest"}
    return "sha256:" + hashlib.sha256(canonical_json(body)).hexdigest()


def with_digest(record: dict) -> dict:
    rec = dict(record)
    rec["digest"] = record_digest(rec)
    return rec


def parse_time(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc)


def identity_triple(record: dict) -> dict:
    """The (authorization_id, revision_id, revision_digest) triple of a
    statement, or of an issuer history record (whose own digest is its
    revision_digest)."""
    return {
        "authorization_id": record.get("authorization_id"),
        "revision_id": record.get("revision_id"),
        "revision_digest": record.get("revision_digest",
                                     record.get("digest")),
    }


def anchored_ref(anchored_at: str):
    """An RFC 3161-style time anchor reference [SIM].

    Semantics (RFC 3161, sections 1 and 2.1): a TimeStampToken binds a
    message imprint (a digest of the data) to a timestamp; a trusted
    existence-by upper bound accounts for timestamp accuracy. It
    does NOT attest that any time asserted *inside* the data is
    accurate. `anchored_at` is an assumed conservative existence-by
    upper bound for regression tests, not raw genTime. This helper
    performs no RFC 3161 token verification.
    """
    return {"type": "rfc3161-style-anchor", "anchored_at": anchored_at}


def event_interval(statement: dict, time_field: str):
    """(lower, upper) datetimes bounding a statement's asserted event
    time, under the timing model above.

    Base interval: [t - eps, t + eps], eps = ASSERTED_EPS_SECONDS.
    If the statement carries a time anchor AND was issued
    contemporaneously with the asserted event (issued_at within eps
    of the event time), the existence bound cuts the upper tail:
    upper = min(t + eps, anchored_at). Event eps itself is never
    narrowed by an anchor.
    """
    t = parse_time(statement[time_field])
    eps = timedelta(seconds=ASSERTED_EPS_SECONDS)
    lower, upper = t - eps, t + eps
    ref = statement.get("time_evidence_ref")
    if ref and ref.get("anchored_at"):
        issued = parse_time(statement["issued_at"])
        if abs((issued - t).total_seconds()) <= ASSERTED_EPS_SECONDS:
            anchored = parse_time(ref["anchored_at"])
            if anchored < upper:
                upper = anchored
    return lower, upper


def interval_is_empty(statement: dict, time_field: str) -> bool:
    """True when the statement's event interval is EMPTY (lower bound
    after the upper bound).

    This arises when an anchored existence bound (anchored_at) is
    earlier than the earliest possible event instant (asserted event
    time minus eps): the contemporaneity cut sets the interval's
    upper bound to anchored_at, below its lower bound. An existence
    bound constrains an event only under the assumption that the
    event precedes a TRUTHFUL acknowledgment -- the anchor attests
    the statement existed by anchored_at, so if the asserted event
    interval cannot precede that bound, the evidence set is
    inconsistent, not informative. The evaluator flags such a
    statement INCONSISTENT before any selection (see
    evaluator.Join._interval_empty)."""
    lower, upper = event_interval(statement, time_field)
    return lower > upper


def existence(statement: dict) -> dict:
    """What is known about WHEN a statement existed, kept separate
    from the event time it asserts. The anchor confidence label is
    a simulated evidence assumption, not a cryptographic verdict."""
    ref = statement.get("time_evidence_ref")
    if ref and ref.get("anchored_at"):
        return {"existence_confidence": "INDEPENDENTLY_ANCHORED",
                "existed_by": ref["anchored_at"],
                "basis": "time anchor over the statement digest "
                         "(existence-by only)"}
    return {"existence_confidence": "ASSERTED_ONLY",
            "existed_by": None,
            "basis": "the statement's own issued_at assertion only"}


def build_receipt(receipt_id, created_at, booked_at, booked_destination,
                  execution_id, enforced_triple, enforcement_point,
                  enforcing_service, referenced_triple=None,
                  tool_name="payment_booking"):
    """Build an AER-1-style execution receipt.

    The committed canonical payload carries the enforced
    revision as the full identity TRIPLE under `enforced_revision`
    (an explicit CLAIM OF USE by the executor [CONVENTION]), or omits
    the member entirely when enforced_triple is None (no use claim).
    `referenced_triple`, when present, is carried under
    `revision_reference`: a mere REFERENCE, which asserts no use.
    """
    payload = {
        "booked_at": booked_at,
        "booked_destination": {"value": booked_destination},
        "enforcement_point": enforcement_point,
        "enforcing_service": enforcing_service,
        "execution_id": execution_id,
        "status": "booked",
    }
    if enforced_triple is not None:
        payload["enforced_revision"] = enforced_triple
    if referenced_triple is not None:
        payload["revision_reference"] = referenced_triple
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=True).encode("utf-8")
    output_hash = "sha256:" + hashlib.sha256(raw).hexdigest()
    tool = {"name": tool_name, "scope": "private", "version": "1.0.0"}
    meta = {"created_at": created_at, "id": receipt_id,
            "output_hash": output_hash,
            "provenance_class": "OBSERVED VIA GATEWAY",
            "receipt_schema_version": "0.4", "tool": tool}
    block = json.dumps(meta, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True).encode("utf-8")
    return {
        "id": receipt_id,
        "receipt_schema_version": "0.4",
        "created_at": created_at,
        "tool": {"name": tool_name, "version": "1.0.0", "scope": "private"},
        "provenance_class": "OBSERVED VIA GATEWAY",
        "canonical_bytes": base64.b64encode(raw).decode("ascii"),
        "output_hash": output_hash,
        "metadata_hash": "sha256:" + hashlib.sha256(block).hexdigest(),
        "verification_status": "verified",
    }


def receipt_hashes_ok(receipt: dict) -> bool:
    try:
        raw = base64.b64decode(receipt["canonical_bytes"], validate=True)
    except Exception:
        return False
    if "sha256:" + hashlib.sha256(raw).hexdigest() != receipt.get("output_hash"):
        return False
    tool = receipt.get("tool", {})
    meta = {"created_at": receipt.get("created_at"), "id": receipt.get("id"),
            "output_hash": receipt.get("output_hash"),
            "provenance_class": receipt.get("provenance_class"),
            "receipt_schema_version": receipt.get("receipt_schema_version"),
            "tool": {"name": tool.get("name"), "scope": tool.get("scope"),
                     "version": tool.get("version")}}
    block = json.dumps(meta, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True).encode("utf-8")
    return "sha256:" + hashlib.sha256(block).hexdigest() == receipt.get("metadata_hash")


def receipt_payload(receipt: dict) -> dict:
    return json.loads(base64.b64decode(receipt["canonical_bytes"]).decode("utf-8"))


def ack_temporality(asserted_time: str, issued_at: str) -> str:
    """CONTEMPORANEOUS if the statement was issued within 300 s of the
    instant it asserts, RETROSPECTIVE otherwise."""
    delta = (parse_time(issued_at) - parse_time(asserted_time)).total_seconds()
    return "CONTEMPORANEOUS" if delta <= 300 else "RETROSPECTIVE"
