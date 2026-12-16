"""Four-fact evaluator for authorization revision histories.

Python 3 standard library only, offline, deterministic.

The evaluator implements the evidence model of
draft-garg-audit-authorization-in-force-01, sections 10-11: for one
authorization history and one booking it derives four facts --
EFFECTIVE (issuer history), RECEIVED (receipt statements), AVAILABLE
(availability statements at the executing point) and REPORTED-USED
(the execution receipt's committed payload) -- each from its own
evidence, each with its own asserter, and each INDETERMINATE when its
evidence is absent. Absence is never read as a negative fact.

Design rules:

  R1 THE JOIN IS REAL. Every statement is validated against the
     unique issuer record: its (authorization_id, revision_id,
     revision_digest) triple must equal the issuer history entry for
     that revision; its asserter must be in scope for its type (a
     ReceiptStatement is asserted by its named receiving_service; an
     AvailabilityStatement by the platform registered for its
     enforcement_point in the fixture's `enforcement_points` map);
     and the execution context (enforcement point / enforcing
     service) is read from the receipt's committed payload. A
     statement failing validation is marked INCONSISTENT, excluded
     from its finding only, and listed in `inconsistent_evidence`.
     It never silently drives a finding, and it never poisons
     another finding.

  R2 COMPLETENESS IS VALIDATED, AND INVALIDATED WHEN UNRECONCILED.
     A CompletenessAssertion may promote the highest witnessed
     revision to "highest actually in place" only after validation:
     its digest must recompute; its asserter must be entitled for
     the scope (authority); for availability it must name the
     enforcement point being evaluated; and its explicit coverage
     (covers_revisions) must exactly match the retained valid
     evidence set for the scope, with no rejected statement in
     scope. Any failure INVALIDATES the assertion for that scope:
     the finding stays at highest-WITNESSED and records the
     invalidation reasons. A missing record alone cannot
     distinguish omission from non-availability -- that ambiguity
     is exactly why the treatment is invalidation, not inference.

  R3 ISSUER-RECORD UNIQUENESS, ENFORCED BEFORE INDEXING. The
     history is grouped by revision_id before indexing: exact
     duplicates (byte-identical records) are deduplicated as the
     same evidence and noted; conflicting records for one revision
     are ALL rejected as inconsistent evidence, the revision is
     excluded from the index, and statements naming it cannot
     join -- in either input order. verify_fixture_digests still
     returns True for such a fixture: digests prove content
     integrity, not uniqueness; the rejection belongs to
     evaluation/indexing.

  R4 EMPTY INTERVALS ARE INCONSISTENT. A statement whose anchored
     existence bound precedes the earliest possible event instant
     has an empty event interval and is rejected before selection:
     an existence bound constrains an event only under the
     assumption that the event precedes a truthful acknowledgment.

  R5 EXISTENCE vs EVENT TIME. Event-time uncertainty (eps = 30 s
     [SIM]) is never narrowed by an anchor. An anchor (RFC 3161
     semantics: the token binds a digest to genTime) establishes
     that a statement EXISTED BY a time; combined with
     contemporaneous issuance it can cut an event interval's upper
     tail (see common.event_interval). Existence confidence is
     reported per statement, separate from event ordering.

  R6 PRECEDENCE, NOT LATEST TIME. Selection among revisions follows
     explicit issuer precedence (revision_id order in the issuer
     history). Every candidate whose uncertainty interval could
     alter the result is evaluated; when a higher-precedence
     candidate's interval overlaps the booking instant, the finding
     is UNCERTAIN_INTERVAL with an explicit candidate set. Findings
     distinguish the highest revision WITNESSED in place from the
     highest ACTUALLY in place: the latter is reported only when a
     validated CompletenessAssertion for that evidence family, as
     of at or after the booking instant, is in evidence.

  R7 REPORTED USE IS GRADED, AND CHECKED AGAINST AVAILABILITY.
     The payload's use claim is graded REFERENCE (a revision is
     named but no use is claimed), CLAIM_OF_USE (the committed
     payload claims the revision was applied), or CORROBORATED_USE
     (a valid EnforcementStatement for the same execution agrees).
     A claim whose revision's availability at the executing point
     is established only AFTER the booking is flagged
     USE_CLAIM_INCONSISTENT_WITH_AVAILABILITY: the claim is
     reported as made and keeps its grade, but the available
     evidence does not corroborate it. The evaluator does not call
     the claim false -- the availability statement is itself an
     unsigned assertion, and the model preserves the discrepancy.

  R8 AVAILABILITY STATEMENTS ASSERT FIRST AVAILABILITY (ONSET).
     An AvailabilityStatement asserts FIRST availability: it states
     that the named revision became available at the named decision
     point at `available_at` -- that the revision was available to
     that decision point FROM that time (the -01 model's wording:
     "available to that decision point from a stated time"; "the
     time from which the revision was available"). It does not
     merely record an observation that the revision happened to be
     available at that time with onset unknown. Consequence: two
     statements for the same (authorization, revision, decision
     point) that assert the SAME onset agree (they corroborate;
     selection treats them as one onset). Two statements asserting
     DIFFERENT onsets cannot both be true of one onset: they are
     conflicting evidence (CONFLICTING_AVAILABILITY_ONSETS), ALL
     are excluded from the available finding, and the conflict is
     recorded in `inconsistent_evidence`. The evaluator never
     silently picks one onset, in either statement order.

  R9 A STATEMENT CANNOT REPORT AN EVENT BEFORE IT WAS ISSUED.
     Every statement family here reports a PAST event (receipt of a
     revision, availability from a time, an execution). A statement
     whose `issued_at` precedes the event time it reports is
     causally impossible as a report of that event -- a
     retrospective attestation in particular is issued AFTER the
     events it attests, and no statement of any temporality can
     attest an event that had not yet occurred when the statement
     was issued. Such a statement is rejected as inconsistent
     evidence in the join (its digest may recompute honestly; the
     rejection is temporal, not cryptographic). Applied uniformly
     to receipt, availability and enforcement statements.

  CAUSAL ORDER. An availability assertion for a revision at a point
     whose asserted time precedes that revision's receipt by the
     receiving service on the modelled path is flagged; the
     statement is excluded as INCONSISTENT unless it carries a
     labelled alternate delivery route (`delivery_route` other than
     the default), in which case it is retained and the route is
     noted.

  INTEGRITY GATE. The public entry points (evaluate,
  evaluate_with_ablation) validate evidence integrity BEFORE any
  finding is derived: EVERY execution receipt's committed hashes
  must recompute, the evidence set must carry EXACTLY ONE execution
  receipt (this model evaluates a single booking; additional
  receipts -- valid or tampered -- are rejected, never ignored),
  and every record's stored digest must recompute over its
  content, or EvidenceIntegrityError is raised and no findings
  are produced. evaluate_with_ablation additionally validates the
  SUPPLIED fixture before transforming it: an ablation must never
  launder an integrity failure in its input (a transformation that
  recomputes digests, or that drops the edited family, would
  otherwise hide a stale-digest edit the ordinary entry point
  rejects). The validation report (join exclusions, completeness
  invalidations) is carried in every result as
  `integrity_validation`.

Findings are derived from evidence structures only; the fixture's
scenario identifier is used solely as an output label.
"""
import csv
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import (ASSERTED_EPS_SECONDS, ack_temporality, canonical_json,
                    event_interval, existence, identity_triple,
                    interval_is_empty, parse_time, receipt_hashes_ok,
                    receipt_payload, record_digest)

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent

STATEMENT_FAMILIES = ("receipt_statements", "availability_statements",
                      "enforcement_statements")


# ------------------------------------------------------------------ digests
def verify_fixture_digests(fixture: dict) -> bool:
    for rec in fixture.get("authorization_history", []):
        if rec.get("digest") != record_digest(rec):
            return False
    for family in STATEMENT_FAMILIES:
        for stmt in fixture.get(family, []):
            if stmt.get("digest") != record_digest(stmt):
                return False
    for rec in fixture.get("completeness_assertions", []):
        if rec.get("digest") != record_digest(rec):
            return False
    return True


# ------------------------------------------------------------------ integrity gate
# The gate below runs BEFORE any finding is derived, inside the
# public entry points themselves. Without it, a caller could edit a
# record's content (an effective time, a destination, an availability
# time) without recomputing its digest and still obtain findings
# derived from the edited content, because the join compares a
# statement's revision_digest against the history record's *stored*
# digest field and never checks that either digest recomputes over
# its record. Entry points therefore never derive findings from
# unvalidated evidence.

class EvidenceIntegrityError(ValueError):
    """Raised when evidence integrity validation fails. No findings
    are derived from evidence that fails this gate."""


def validate_evidence_integrity(fixture: dict) -> dict:
    """Validate evidence integrity BEFORE findings are derived.

    Hard failures (raise EvidenceIntegrityError, no findings):
      * the execution receipt is absent, or MORE THAN ONE execution
        receipt is present (the single-booking model carries
        exactly one; an additional receipt is rejected outright,
        never silently ignored), or ANY receipt's committed hashes
        do not recompute;
      * any record's stored digest does not recompute over its
        content (issuer history records, all statement families,
        completeness assertions).

    Validation outcomes (reported, not raised): the join validation
    pass -- identity triples, actor scope, issuer-record uniqueness,
    empty-interval rejection, issuance-before-event rejection
    (R9), conflicting availability onsets (R8) -- and completeness
    reconciliation for every scope. Statements the join excludes
    are listed in the report, so a caller can see *before* any
    finding which evidence was excluded and why.
    """
    failures = []
    receipts = fixture.get("execution_receipts") or []
    if not receipts:
        failures.append("no execution receipt present; the booking "
                        "instant cannot be derived from committed "
                        "evidence")
    else:
        if len(receipts) != 1:
            failures.append(
                "the single-booking model carries exactly one "
                "execution receipt; found %d -- additional receipts "
                "are rejected, not ignored" % len(receipts))
        for idx, receipt in enumerate(receipts):
            if not receipt_hashes_ok(receipt):
                failures.append(
                    "execution receipt [%d] hashes do not recompute "
                    "over the committed canonical payload" % idx)
    bad_digests = []
    for idx, rec in enumerate(fixture.get("authorization_history", [])):
        if rec.get("digest") != record_digest(rec):
            bad_digests.append(
                "authorization_history[%d] (revision %r): stored "
                "digest does not recompute over the record's content"
                % (idx, rec.get("revision_id")))
    for family in STATEMENT_FAMILIES:
        for idx, stmt in enumerate(fixture.get(family, [])):
            if stmt.get("digest") != record_digest(stmt):
                bad_digests.append(
                    "%s[%d] (revision %r): stored digest does not "
                    "recompute over the statement's content"
                    % (family, idx, stmt.get("revision_id")))
    for idx, rec in enumerate(fixture.get("completeness_assertions",
                                          [])):
        if rec.get("digest") != record_digest(rec):
            bad_digests.append(
                "completeness_assertions[%d] (scope %r): stored "
                "digest does not recompute over the assertion's "
                "content" % (idx, rec.get("scope")))
    if bad_digests:
        failures.append("record digests do not recompute: "
                        + "; ".join(bad_digests))
    if failures:
        raise EvidenceIntegrityError(
            "evidence integrity validation failed before any finding "
            "was derived: " + "; ".join(failures))
    join = Join(fixture)
    payload = receipt_payload(receipts[0])
    booking_time = payload["booked_at"]
    invalidations = []
    for scope in ("authorization_history", "receipt_statements",
                  "availability_statements"):
        _, inv = validate_completeness(
            join, scope, booking_time,
            point=payload.get("enforcement_point"),
            service=payload.get("enforcing_service"))
        invalidations.extend(inv)
    return {
        "validated": True,
        "receipt_hashes_verified": True,
        "record_digests_verified": True,
        "join_inconsistent_evidence": join.inconsistent,
        "conflicted_revisions": join.conflicted_revisions,
        "duplicate_history_records": join.duplicate_notes,
        "completeness_invalidations": sorted(set(invalidations)),
    }


# ------------------------------------------------------------------ timing
def classify_time(statement, time_field, booking_time):
    """'before' (interval entirely at or before booking), 'after'
    (interval entirely after booking) or 'uncertain' (overlap)."""
    lower, upper = event_interval(statement, time_field)
    b = parse_time(booking_time)
    if upper <= b:
        return "before"
    if lower > b:
        return "after"
    return "uncertain"


def interval_confidence(statement, time_field, booking_time):
    """Timing confidence for one statement's ordering claim."""
    cls = classify_time(statement, time_field, booking_time)
    if cls == "uncertain":
        return "UNCERTAIN_INTERVAL"
    ex = existence(statement)
    if ex["existence_confidence"] == "INDEPENDENTLY_ANCHORED":
        return "INDEPENDENTLY_ANCHORED"
    return "ASSERTED_ONLY"


# ------------------------------------------------------------------ join
class Join:
    """Validated view of a fixture's evidence (design rule R1)."""

    def __init__(self, fixture):
        self.fixture = fixture
        self.auth_id = fixture.get("authorization_id")
        self.inconsistent = []
        self.history = {}
        self.precedence = []
        self.conflicted_revisions = []
        self.duplicate_notes = []
        self._index_history()
        self.valid = {fam: [] for fam in STATEMENT_FAMILIES}
        self._validate()

    def _index_history(self):
        """Index the issuer history, enforcing uniqueness of
        (authorization_id, revision_id) BEFORE indexing
        (design rule R3).

        Records are grouped by revision_id. Exact duplicates
        (byte-identical records) are the same evidence repeated:
        they are deduplicated and the repetition is noted.
        Conflicting records for one revision (same identity,
        different content, each digest-valid on its own) are ALL
        rejected as inconsistent evidence and the revision is
        excluded from the index: there is no unique issuer record
        to join against, in either input order. Digests prove
        content integrity, not uniqueness, so this rejection
        belongs here, not in verify_fixture_digests."""
        grouped = {}
        for rec in self.fixture.get("authorization_history", []):
            grouped.setdefault(rec["revision_id"], []).append(rec)
        for rev_id, recs in grouped.items():
            self.precedence.append(rev_id)
            if len({canonical_json(r) for r in recs}) == 1:
                if len(recs) > 1:
                    self.duplicate_notes.append(
                        "revision %r appears %d times as an exact "
                        "duplicate (byte-identical issuer records); "
                        "deduplicated as the same evidence"
                        % (rev_id, len(recs)))
                self.history[rev_id] = recs[0]
            else:
                self.conflicted_revisions.append(rev_id)
                self.inconsistent.append({
                    "family": "authorization_history",
                    "statement_type": "IssuerHistoryRecord",
                    "revision_id": rev_id,
                    "enforcement_point": None,
                    "reason": "conflicting issuer records for "
                              "revision %r: %d distinct digest-valid "
                              "records share one revision identity; "
                              "uniqueness is enforced before indexing, "
                              "so all are rejected and the revision is "
                              "excluded from the index (order-"
                              "independent)" % (rev_id, len(recs)),
                })

    def _reject(self, family, stmt, reason):
        self.inconsistent.append({
            "family": family,
            "statement_type": stmt.get("statement_type"),
            "revision_id": stmt.get("revision_id"),
            "enforcement_point": stmt.get("enforcement_point"),
            "reason": reason,
        })

    def _interval_empty(self, family, stmt, time_field):
        """Reject a statement whose event interval is empty
        (design rule R4): its anchored existence bound
        precedes the earliest possible event instant. Flagged before
        any selection; other findings are unaffected."""
        if not interval_is_empty(stmt, time_field):
            return False
        lower, upper = event_interval(stmt, time_field)
        ref = stmt.get("time_evidence_ref") or {}
        self._reject(family, stmt,
                     "empty interval: the anchored existence bound "
                     "%s precedes the earliest possible event instant "
                     "%s (asserted %s minus %ds event uncertainty), "
                     "so the event interval is empty; an existence "
                     "bound constrains an event only under the "
                     "assumption that the event precedes a truthful "
                     "acknowledgment, so this evidence is "
                     "inconsistent, not informative"
                     % (ref.get("anchored_at"),
                        lower.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        stmt.get(time_field), ASSERTED_EPS_SECONDS))
        return True

    def _issued_before_event(self, family, stmt, time_field):
        """Reject a statement issued BEFORE the event time it
        reports (design rule R9). Every statement family here
        reports a past event; a retrospective attestation is
        issued after the events it attests, and no statement can
        report an event that had not yet occurred when the
        statement was issued. The rejection is temporal, not
        cryptographic: the statement's digest may recompute
        honestly over the impossible claim."""
        issued = stmt.get("issued_at")
        event = stmt.get(time_field)
        if not issued or not event:
            return False
        if parse_time(issued) < parse_time(event):
            self._reject(family, stmt,
                         "issued_at %s precedes the %s %s the "
                         "statement reports: a statement reporting "
                         "a past event cannot be issued before that "
                         "event (a retrospective attestation is "
                         "issued after the events it attests); the "
                         "evidence is causally inconsistent "
                         "(design rule R9)"
                         % (issued, time_field, event))
            return True
        return False

    def _check_triple(self, family, stmt):
        """Join the statement's identity triple to the unique issuer
        record. Returns True when the statement may be used."""
        if stmt.get("authorization_id") != self.auth_id:
            self._reject(family, stmt,
                         "authorization_id %r does not match the "
                         "fixture authorization %r"
                         % (stmt.get("authorization_id"), self.auth_id))
            return False
        if stmt.get("revision_id") in self.conflicted_revisions:
            self._reject(family, stmt,
                         "revision_id %r has conflicting issuer "
                         "records; uniqueness is enforced before "
                         "indexing, so no unique issuer record exists "
                         "to join against"
                         % (stmt.get("revision_id"),))
            return False
        rec = self.history.get(stmt.get("revision_id"))
        if rec is None:
            self._reject(family, stmt,
                         "revision_id %r has no issuer record"
                         % (stmt.get("revision_id"),))
            return False
        if rec.get("authorization_id") != self.auth_id:
            self._reject(family, stmt,
                         "issuer record for revision %r belongs to a "
                         "different authorization"
                         % (stmt.get("revision_id"),))
            return False
        if stmt.get("revision_digest") != rec.get("digest"):
            self._reject(family, stmt,
                         "revision_digest does not match the issuer "
                         "record's digest for revision %r"
                         % (stmt.get("revision_id"),))
            return False
        return True

    def _validate(self):
        fx = self.fixture
        points = fx.get("enforcement_points", {})
        for stmt in fx.get("receipt_statements", []):
            if not self._check_triple("receipt_statements", stmt):
                continue
            if stmt.get("asserted_by") != stmt.get("receiving_service"):
                self._reject("receipt_statements", stmt,
                             "asserter %r is not the named receiving "
                             "service %r (actor scope)"
                             % (stmt.get("asserted_by"),
                                stmt.get("receiving_service")))
                continue
            if self._interval_empty("receipt_statements", stmt,
                                    "received_at"):
                continue
            if self._issued_before_event("receipt_statements", stmt,
                                         "received_at"):
                continue
            self.valid["receipt_statements"].append(stmt)
        for stmt in fx.get("availability_statements", []):
            if not self._check_triple("availability_statements", stmt):
                continue
            platform = points.get(stmt.get("enforcement_point"), {})
            expected = platform.get("platform")
            if expected is None or stmt.get("asserted_by") != expected:
                self._reject("availability_statements", stmt,
                             "asserter %r is not the platform %r "
                             "registered for enforcement point %r "
                             "(actor scope)"
                             % (stmt.get("asserted_by"), expected,
                                stmt.get("enforcement_point")))
                continue
            if self._interval_empty("availability_statements", stmt,
                                    "available_at"):
                continue
            if self._issued_before_event("availability_statements",
                                         stmt, "available_at"):
                continue
            self.valid["availability_statements"].append(stmt)
        for stmt in fx.get("enforcement_statements", []):
            if not self._check_triple("enforcement_statements", stmt):
                continue
            platform = points.get(stmt.get("enforcement_point"), {})
            expected = platform.get("platform")
            if expected is None or stmt.get("asserted_by") != expected:
                self._reject("enforcement_statements", stmt,
                             "asserter %r is not the platform %r "
                             "registered for enforcement point %r "
                             "(actor scope)"
                             % (stmt.get("asserted_by"), expected,
                                stmt.get("enforcement_point")))
                continue
            if self._interval_empty("enforcement_statements", stmt,
                                    "executed_at"):
                continue
            if self._issued_before_event("enforcement_statements",
                                         stmt, "executed_at"):
                continue
            self.valid["enforcement_statements"].append(stmt)
        self._causal_order()
        self._availability_onset_conflicts()

    def _causal_order(self):
        """Availability cannot precede receipt on the modelled path
        (design rule R5). Statements with a labelled alternate delivery
        route are retained and noted instead."""
        receipts = {}
        for s in self.valid["receipt_statements"]:
            receipts.setdefault(s["revision_id"], []).append(
                parse_time(s["received_at"]))
        keep = []
        for stmt in self.valid["availability_statements"]:
            route = stmt.get("delivery_route", "via_receiving_service")
            times = receipts.get(stmt["revision_id"])
            if (route == "via_receiving_service" and times
                    and parse_time(stmt["available_at"]) < min(times)):
                self._reject("availability_statements", stmt,
                             "available_at %s precedes receipt of "
                             "revision %r at %s on the modelled path "
                             "and no alternate route is labelled "
                             "(causal order)"
                             % (stmt["available_at"], stmt["revision_id"],
                                min(times).strftime("%Y-%m-%dT%H:%M:%SZ")))
                continue
            keep.append(stmt)
        self.valid["availability_statements"] = keep

    def _availability_onset_conflicts(self):
        """Conflicting availability onsets (design rule R8).

        An AvailabilityStatement asserts FIRST availability: the
        revision was available at its decision point FROM
        `available_at`. Statements for the same (revision,
        enforcement point) asserting the SAME onset agree and are
        retained (selection reads them as one onset). Statements
        asserting DIFFERENT onsets cannot all be true of a single
        onset: ALL of them are excluded as inconsistent evidence
        with reason code CONFLICTING_AVAILABILITY_ONSETS, and the
        available finding is derived without them (the revision is
        unwitnessed at that point unless other, non-conflicting
        evidence speaks). Grouping is over the retained set, so the
        outcome is independent of statement order."""
        groups = {}
        for stmt in self.valid["availability_statements"]:
            key = (stmt["revision_id"], stmt.get("enforcement_point"))
            groups.setdefault(key, []).append(stmt)
        keep = []
        for (rev, point), stmts in groups.items():
            onsets = sorted({s["available_at"] for s in stmts})
            if len(onsets) == 1:
                keep.extend(stmts)
                continue
            for stmt in stmts:
                self._reject(
                    "availability_statements", stmt,
                    "CONFLICTING_AVAILABILITY_ONSETS: %d statements "
                    "for revision %r at enforcement point %r assert "
                    "different first-availability onsets %s; an "
                    "availability statement asserts the time FROM "
                    "which the revision was available (design rule "
                    "R8), so at most one onset can be true and the "
                    "evaluator does not choose between them -- all "
                    "are excluded and the conflict is recorded"
                    % (len(stmts), rev, point, onsets))
        self.valid["availability_statements"] = keep


def _completeness_candidates(fixture, scope, booking_time):
    """CompletenessAssertions matching scope, authorization and
    as-of at or after the booking instant (before validation)."""
    return [a for a in fixture.get("completeness_assertions", [])
            if (a.get("scope") == scope
                and a.get("authorization_id")
                == fixture.get("authorization_id")
                and a.get("as_of", "") >= booking_time)]


def _retained_revisions(root, scope, point=None, service=None):
    """The revision set the retained VALID evidence covers for a
    scope: valid statements in the family (restricted to the point /
    service the finding is about), or the indexed issuer history."""
    if scope == "authorization_history":
        return set(root.history.keys())
    stmts = root.valid.get(scope, [])
    if scope == "availability_statements" and point is not None:
        stmts = [s for s in stmts
                 if s.get("enforcement_point") == point]
    if scope == "receipt_statements" and service is not None:
        stmts = [s for s in stmts
                 if s.get("receiving_service") == service]
    return {s["revision_id"] for s in stmts}


def validate_completeness(join, scope, booking_time, point=None,
                          service=None):
    """Validate a CompletenessAssertion for `scope` before it may
    promote a witnessed finding to highest-actually (design rule
    R2). Returns (assertion_or_None, invalidations).

    An assertion is usable only if ALL of the following hold:
      * digest -- its digest recomputes over its content;
      * authority -- its asserter is entitled for the scope: for
        availability, the platform registered for the enforcement
        point the assertion names; for receipt, the enforcing
        service whose statements the finding is about; for the
        issuer history, no issuer identity is named in the evidence
        to validate authority against, so no history-scope assertion
        can be validated in this model;
      * point -- for availability, the assertion names the very
        enforcement point being evaluated;
      * coverage -- the assertion carries an explicit coverage set
        (covers_revisions) that EXACTLY matches the retained valid
        evidence set for the scope, and no statement in the scope
        was rejected as inconsistent. Either failure means the
        claimed completeness cannot be reconciled with the evidence
        in hand -- including the stale case, where a statement the
        assertion enumerates is no longer retained (removed after
        issuance): a missing record cannot distinguish omission from
        non-availability, so the treatment is INVALIDATION of the
        promotion, never an inference about the missing revision.
    """
    root = getattr(join, "_root", join)
    fixture = root.fixture
    invalidations = []
    for a in _completeness_candidates(fixture, scope, booking_time):
        reasons = []
        if a.get("digest") != record_digest(a):
            reasons.append("its digest does not recompute over its "
                           "content")
        if scope == "availability_statements":
            named_point = a.get("enforcement_point")
            if point is not None and named_point != point:
                reasons.append("it names enforcement point %r, not "
                               "the point being evaluated %r"
                               % (named_point, point))
            platform = fixture.get("enforcement_points", {}).get(
                named_point, {}).get("platform")
            if a.get("asserted_by") != platform:
                reasons.append("asserter %r is not the platform %r "
                               "registered for enforcement point %r "
                               "(authority)"
                               % (a.get("asserted_by"), platform,
                                  named_point))
        elif scope == "receipt_statements":
            if service is not None and a.get("asserted_by") != service:
                reasons.append("asserter %r is not the enforcing "
                               "service %r whose receipt statements "
                               "the finding is about (authority)"
                               % (a.get("asserted_by"), service))
        elif scope == "authorization_history":
            reasons.append("no issuer identity is named in the "
                           "evidence against which the authority of "
                           "a history-scope completeness assertion "
                           "could be validated")
        covers = a.get("covers_revisions")
        if covers is None:
            reasons.append("it carries no explicit coverage "
                           "(covers_revisions), so its claimed set "
                           "cannot be reconciled with the retained "
                           "evidence")
        else:
            rejected = [i for i in root.inconsistent
                        if i["family"] == scope
                        and (scope != "availability_statements"
                             or point is None
                             or i.get("enforcement_point")
                             in (point, None))]
            if rejected:
                reasons.append("completeness cannot be reconciled: "
                               "%d statement(s) in this scope were "
                               "rejected as inconsistent evidence, so "
                               "the asserted complete set is not the "
                               "set in evidence" % len(rejected))
            retained = _retained_revisions(root, scope, point, service)
            if set(covers) != retained:
                reasons.append("asserted coverage %s does not match "
                               "the retained evidence set %s for "
                               "this scope: a covered revision has "
                               "no retained statement, or a retained "
                               "statement falls outside the asserted "
                               "coverage -- a missing record cannot "
                               "distinguish omission from "
                               "non-availability, so the assertion is "
                               "unreconciled (stale) for this "
                               "evidence set"
                               % (sorted(str(c) for c in covers),
                                  sorted(str(r) for r in retained)))
        if reasons:
            invalidations.extend(
                "completeness assertion for scope %s invalidated: %s"
                % (scope, r) for r in reasons)
        else:
            return a, invalidations
    return None, invalidations


def completeness_for(fixture, scope, booking_time):
    """Backwards-compatible existence check: a CompletenessAssertion
    covering `scope` as of at or after the booking instant, joined to
    this authorization, or None. NOTE: existence alone
    no longer supports promotion -- findings use
    validate_completeness, which additionally checks digest,
    authority, point and coverage reconciliation."""
    cands = _completeness_candidates(fixture, scope, booking_time)
    return cands[0] if cands else None


# ------------------------------------------------------------------ selection
def precedence_selection(candidates, precedence):
    """candidates: {revision_id: 'before'|'after'|'uncertain'}.
    Selection follows issuer precedence (design rule R6). Returns a dict
    with the definite highest in-place revision (or None), the
    candidate set when uncertainty could alter the result, and the
    status."""
    order = {rev: i for i, rev in enumerate(precedence)}
    before = [r for r, c in candidates.items() if c == "before"]
    uncertain = [r for r, c in candidates.items() if c == "uncertain"]
    definite = max(before, key=lambda r: order[r]) if before else None
    higher_uncertain = [r for r in uncertain
                        if definite is None or order[r] > order[definite]]
    if higher_uncertain:
        cand = sorted(set(([definite] if definite is not None else [])
                          + higher_uncertain), key=lambda r: order[r])
        return {"revision": None, "status": "UNCERTAIN_INTERVAL",
                "candidates": cand, "definite": definite}
    return {"revision": definite,
            "status": "ESTABLISHED" if definite is not None else "INDETERMINATE",
            "candidates": [definite] if definite is not None else [],
            "definite": definite}


def _label(sel):
    if sel["status"] == "UNCERTAIN_INTERVAL":
        return "UNCERTAIN_INTERVAL"
    if sel["revision"] is None:
        return "INDETERMINATE"
    return str(sel["revision"])


def _confidence_for_selection(sel, key_stmt, time_field, booking_time):
    if sel["status"] == "UNCERTAIN_INTERVAL":
        return "UNCERTAIN_INTERVAL"
    if key_stmt is None:
        return "ASSERTED_ONLY"
    return interval_confidence(key_stmt, time_field, booking_time)


# ------------------------------------------------------------------ findings
def effective_finding(join, booking_time):
    indexed = [join.history[r] for r in join.precedence
               if r in join.history]
    if (not indexed and not join.conflicted_revisions) or any(
            r.get("effective_at") is None for r in indexed):
        return {"revision": None, "label": "INDETERMINATE",
                "status": "INDETERMINATE",
                "sufficiency": "INSUFFICIENT_NO_EFFECTIVE_TIME",
                "timing_confidence": "ASSERTED_ONLY",
                "candidates": [], "witnessed_revision": None,
                "completeness_asserted": False,
                "completeness_valid": False,
                "completeness_invalidations": [],
                "highest_actually": None,
                "detail": "issuer history is absent or a revision lacks "
                          "effective_at, so the effective revision cannot "
                          "be determined"}
    candidates = {r["revision_id"]: classify_time(r, "effective_at",
                                                  booking_time)
                  for r in indexed}
    for rev in join.conflicted_revisions:
        # A conflicted revision has no unique issuer record, so its
        # effective claim cannot be classified; it is carried as an
        # uncertain candidate that can block a definite selection
        # (design rule R3).
        candidates[rev] = "uncertain"
    sel = precedence_selection(candidates, join.precedence)
    key = None
    if sel["revision"] is not None:
        key = join.history[sel["revision"]]
    elif sel["candidates"]:
        key = join.history.get(sel["candidates"][-1])
    rev = sel["revision"]
    dest = None
    if rev is not None:
        d = join.history[rev].get("destination")
        dest = d["value"] if d else None
    comp, comp_invalid = validate_completeness(
        join, "authorization_history", booking_time)
    return {"revision": rev, "label": _label(sel), "status": sel["status"],
            "sufficiency": "SUFFICIENT",
            "timing_confidence": _confidence_for_selection(
                sel, key, "effective_at", booking_time),
            "candidates": sel["candidates"],
            "witnessed_revision": rev,
            "completeness_asserted": bool(_completeness_candidates(
                join.fixture, "authorization_history", booking_time)),
            "completeness_valid": comp is not None,
            "completeness_invalidations": comp_invalid,
            "highest_actually": rev if (comp is not None
                                        and sel["status"] == "ESTABLISHED")
            else None,
            "destination": dest,
            "detail": "highest-precedence revision whose effective_at "
                      "interval is established at or before the booking "
                      "instant on the uniquely indexed issuer history "
                      "(precedence selection, design rule R6; "
                      "uniqueness enforced before indexing, R3)"}


def _statement_selection(join, family, time_field, booking_time, scope,
                         point=None, service=None):
    stmts = join.valid[family]
    by_rev = {}
    for s in stmts:
        by_rev.setdefault(s["revision_id"], []).append(s)
    candidates = {}
    key_stmts = {}
    for rev, ss in by_rev.items():
        cls = [classify_time(s, time_field, booking_time) for s in ss]
        if "before" in cls:
            candidates[rev] = "before"
            key_stmts[rev] = [s for s, c in zip(ss, cls) if c == "before"][0]
        elif "uncertain" in cls:
            candidates[rev] = "uncertain"
            key_stmts[rev] = [s for s, c in zip(ss, cls)
                              if c == "uncertain"][0]
        else:
            candidates[rev] = "after"
            key_stmts[rev] = ss[0]
    sel = precedence_selection(candidates, join.precedence)
    key = None
    if sel["revision"] is not None:
        key = key_stmts.get(sel["revision"])
    elif sel["candidates"]:
        key = key_stmts.get(sel["candidates"][-1])
    comp, comp_invalid = validate_completeness(
        join, scope, booking_time, point=point, service=service)
    witnessed = sel["revision"]
    sel = dict(sel)
    sel["key_statement"] = key
    sel["witnessed_revision"] = witnessed
    sel["completeness_asserted"] = bool(_completeness_candidates(
        join.fixture, scope, booking_time))
    sel["completeness_valid"] = comp is not None
    sel["completeness_invalidations"] = comp_invalid
    sel["highest_actually"] = (witnessed if (comp is not None
                                             and sel["status"] == "ESTABLISHED")
                               else None)
    sel["unwitnessed_revisions"] = [r for r in join.precedence
                                    if r not in by_rev]
    return sel


def received_finding(join, booking_time, enforcing_service):
    all_stmts = join.valid["receipt_statements"]
    stmts = [s for s in all_stmts
             if s.get("receiving_service") == enforcing_service]
    other = sorted({s.get("receiving_service") for s in all_stmts
                    if s.get("receiving_service") != enforcing_service})
    base = {"other_receiving_services": other}
    if not stmts:
        return dict(base, revision=None, label="INDETERMINATE",
                    status="INDETERMINATE",
                    sufficiency="INSUFFICIENT_NO_RECEIPT_STATEMENT_FOR_"
                                "ENFORCING_SERVICE",
                    timing_confidence="ASSERTED_ONLY",
                    candidates=[],
                    witnessed_revision=None, completeness_asserted=False,
                    completeness_valid=False,
                    completeness_invalidations=[],
                    highest_actually=None,
                    unwitnessed_revisions=list(join.precedence),
                    detail="no valid ReceiptStatement names the enforcing "
                           "service, so receipt by that service cannot be "
                           "determined (not a negative fact)")
    sel = _statement_selection(
        _SubJoin(join, stmts), "receipt_statements", "received_at",
        booking_time, "receipt_statements", service=enforcing_service)
    return dict(base, revision=sel["revision"], label=_label(sel),
                status=sel["status"], sufficiency="SUFFICIENT",
                timing_confidence=_confidence_for_selection(
                    sel, sel["key_statement"], "received_at", booking_time),
                candidates=sel["candidates"],
                witnessed_revision=sel["witnessed_revision"],
                completeness_asserted=sel["completeness_asserted"],
                completeness_valid=sel["completeness_valid"],
                completeness_invalidations=sel[
                    "completeness_invalidations"],
                highest_actually=sel["highest_actually"],
                unwitnessed_revisions=sel["unwitnessed_revisions"],
                detail="highest-precedence revision with a valid "
                       "ReceiptStatement naming the enforcing service "
                       "whose received_at is established before the "
                       "booking instant; revisions without such a "
                       "statement are unwitnessed, not 'not received'")


class _SubJoin:
    """A Join view restricted to a statement subset (same history,
    precedence and fixture; validation already applied)."""

    def __init__(self, join, receipt_stmts=None, avail_stmts=None):
        self.fixture = join.fixture
        self.precedence = join.precedence
        self.history = join.history
        self._root = getattr(join, "_root", join)
        self.valid = {
            "receipt_statements": (receipt_stmts if receipt_stmts is not None
                                   else join.valid["receipt_statements"]),
            "availability_statements": (avail_stmts if avail_stmts is not None
                                        else join.valid["availability_statements"]),
            "enforcement_statements": join.valid["enforcement_statements"],
        }


def available_finding(join, booking_time, enforcement_point):
    all_stmts = join.valid["availability_statements"]
    by_point = {}
    for point in sorted({s.get("enforcement_point") for s in all_stmts}):
        sub = _SubJoin(join, avail_stmts=[s for s in all_stmts
                                          if s.get("enforcement_point") == point])
        sel = _statement_selection(sub, "availability_statements",
                                   "available_at", booking_time,
                                   "availability_statements", point=point)
        by_point[point] = _label(sel)
    stmts = [s for s in all_stmts
             if s.get("enforcement_point") == enforcement_point]
    supplementary = {p: v for p, v in by_point.items()
                     if p != enforcement_point}
    base = {"supplementary_availability_by_point": supplementary}
    if not stmts:
        return dict(base, revision=None, label="INDETERMINATE",
                    status="INDETERMINATE",
                    sufficiency="INSUFFICIENT_NO_AVAILABILITY_STATEMENT_FOR_"
                                "ENFORCEMENT_POINT",
                    timing_confidence="ASSERTED_ONLY",
                    candidates=[],
                    witnessed_revision=None, completeness_asserted=False,
                    completeness_valid=False,
                    completeness_invalidations=[],
                    highest_actually=None,
                    unwitnessed_revisions=list(join.precedence),
                    detail="no valid AvailabilityStatement covers the "
                           "executing enforcement point, so availability "
                           "there cannot be determined (not a negative fact)")
    sub = _SubJoin(join, avail_stmts=stmts)
    sel = _statement_selection(sub, "availability_statements",
                               "available_at", booking_time,
                               "availability_statements",
                               point=enforcement_point)
    return dict(base, revision=sel["revision"], label=_label(sel),
                status=sel["status"], sufficiency="SUFFICIENT",
                timing_confidence=_confidence_for_selection(
                    sel, sel["key_statement"], "available_at", booking_time),
                candidates=sel["candidates"],
                witnessed_revision=sel["witnessed_revision"],
                completeness_asserted=sel["completeness_asserted"],
                completeness_valid=sel["completeness_valid"],
                completeness_invalidations=sel[
                    "completeness_invalidations"],
                highest_actually=sel["highest_actually"],
                unwitnessed_revisions=sel["unwitnessed_revisions"],
                detail="highest-precedence revision with a valid "
                       "AvailabilityStatement for the executing "
                       "enforcement point whose available_at is "
                       "established before the booking instant; the "
                       "value is the highest WITNESSED unless a "
                       "validated completeness assertion is in evidence")


def enforced_finding(join):
    fixture = join.fixture
    receipts = fixture.get("execution_receipts") or []
    if not receipts or not receipt_hashes_ok(receipts[0]):
        return {"revision": None, "label": "INDETERMINATE",
                "status": "INDETERMINATE",
                "sufficiency": "INSUFFICIENT_RECEIPT_UNRESOLVABLE",
                "timing_confidence": "ASSERTED_ONLY",
                "grade": "NONE", "candidates": [],
                "availability_consistency": "NOT_APPLICABLE",
                "flags": [],
                "detail": "execution receipt absent or its hashes do not "
                          "recompute, so the committed payload cannot be "
                          "read"}
    payload = receipt_payload(receipts[0])
    claim = payload.get("enforced_revision")
    reference = payload.get("revision_reference")
    if claim is None:
        if reference is not None:
            return {"revision": None, "label": "INDETERMINATE",
                    "status": "INDETERMINATE",
                    "sufficiency": "INSUFFICIENT_REFERENCE_ONLY",
                    "timing_confidence": "ASSERTED_ONLY",
                    "grade": "REFERENCE",
                    "candidates": [],
                    "availability_consistency": "NOT_APPLICABLE",
                    "flags": [],
                    "detail": "the committed payload carries a revision "
                              "REFERENCE (%s) but no claim of use; a "
                              "reference is not evidence of enforcement"
                              % (reference,)}
        return {"revision": None, "label": "INDETERMINATE",
                "status": "INDETERMINATE",
                "sufficiency": "INSUFFICIENT_NO_USE_CLAIM_IN_PAYLOAD",
                "timing_confidence": "ASSERTED_ONLY",
                "grade": "NONE", "candidates": [],
                "availability_consistency": "NOT_APPLICABLE",
                "flags": [],
                "detail": "the committed payload carries no use claim, "
                          "so the enforced revision cannot be determined "
                          "from the execution evidence (enforcement is "
                          "not inferable from availability or receipt)"}
    # The payload's own claim must join to the issuer record.
    rec = join.history.get(claim.get("revision_id"))
    if (claim.get("authorization_id") != join.auth_id or rec is None
            or claim.get("revision_digest") != rec.get("digest")):
        join.inconsistent.append({
            "family": "execution_receipts",
            "statement_type": "ExecutionPayloadUseClaim",
            "revision_id": claim.get("revision_id"),
            "reason": "payload use-claim identity triple does not join "
                      "to the unique issuer record"})
        return {"revision": None, "label": "INDETERMINATE",
                "status": "INDETERMINATE",
                "sufficiency": "INSUFFICIENT_USE_CLAIM_JOIN_FAILURE",
                "timing_confidence": "ASSERTED_ONLY",
                "grade": "CLAIM_OF_USE_REJECTED", "candidates": [],
                "availability_consistency": "NOT_APPLICABLE",
                "flags": [],
                "detail": "the payload's use claim carries an identity "
                          "triple that does not join to the issuer "
                          "record; the claim is rejected"}
    rev = claim["revision_id"]
    # Corroboration: a valid EnforcementStatement by the decision
    # point's platform, for this execution, agreeing on the triple.
    corroborated = False
    contradicted = False
    for s in join.valid["enforcement_statements"]:
        if s.get("execution_id") != payload.get("execution_id"):
            continue
        if identity_triple(s) == claim:
            corroborated = True
        else:
            contradicted = True
    grade = "CORROBORATED_USE" if corroborated else "CLAIM_OF_USE"
    detail = ("use claim for revision %s read from the execution "
              "receipt's committed canonical payload (identity triple, "
              "application convention); grade %s"
              % (rev, grade))
    if contradicted:
        detail += ("; a valid EnforcementStatement for this execution "
                   "names a different revision (contradiction reported "
                   "in conflicts)")
    # Availability corroboration (design rule R7): what do the valid
    # availability statements for the CLAIMED revision, at the
    # executing point, establish about its availability at the
    # booking instant? Aggregation mirrors statement selection:
    # an established-before statement settles consistency; otherwise
    # an uncertain one leaves it unresolved; otherwise statements
    # established only after the booking make the claim inconsistent
    # with the availability evidence.
    point = payload.get("enforcement_point")
    booked_at = payload.get("booked_at")
    classes = [classify_time(s, "available_at", booked_at)
               for s in join.valid["availability_statements"]
               if s["revision_id"] == rev
               and s.get("enforcement_point") == point]
    flags = []
    if "before" in classes:
        consistency = "CONSISTENT"
    elif "uncertain" in classes:
        consistency = "UNRESOLVED"
    elif classes:
        consistency = "INCONSISTENT"
    else:
        consistency = "UNRESOLVED"
    if consistency == "INCONSISTENT":
        flags.append("USE_CLAIM_INCONSISTENT_WITH_AVAILABILITY")
        detail += ("; FLAGGED USE_CLAIM_INCONSISTENT_WITH_AVAILABILITY: "
                   "the claim names revision %s, but its availability "
                   "at %s is established only after the %s booking, so "
                   "the availability evidence does not corroborate the "
                   "claim. The claim is reported as made and keeps its "
                   "grade; the evaluator does not call it false -- the "
                   "availability statement is itself an unsigned "
                   "assertion, and the discrepancy is preserved, not "
                   "resolved" % (rev, point, booked_at))
    elif consistency == "UNRESOLVED":
        detail += ("; availability corroboration unresolved: no valid "
                   "availability statement establishes whether revision "
                   "%s was available at %s at the booking instant"
                   % (rev, point))
    return {"revision": rev, "label": str(rev), "status": "ESTABLISHED",
            "sufficiency": "SUFFICIENT",
            "timing_confidence": "ASSERTED_ONLY",
            "grade": grade, "candidates": [rev],
            "corroborated": corroborated, "contradicted": contradicted,
            "availability_consistency": consistency,
            "flags": flags,
            "detail": detail}


# ------------------------------------------------------------------ conflicts
def find_conflicts(join, findings, payload):
    conflicts = []
    enf = findings["enforced"]
    if enf["revision"] is not None:
        rec = join.history.get(enf["revision"])
        booked = payload["booked_destination"]["value"]
        if rec is not None:
            dest = rec.get("destination")
            dest_value = dest["value"] if dest else None
            if dest_value != booked:
                conflicts.append({
                    "code": "ENFORCED_DESTINATION_MISMATCH",
                    "detail": "the use claim names revision %s, which "
                              "authorizes destination %s, but the "
                              "booking is to destination %s"
                              % (enf["revision"], dest_value, booked)})
        # Use claimed for a revision established available only after
        # the booking at the executing point.
        point = payload.get("enforcement_point")
        for s in join.valid["availability_statements"]:
            if (s["revision_id"] == enf["revision"]
                    and s.get("enforcement_point") == point
                    and classify_time(s, "available_at",
                                      payload["booked_at"]) == "after"):
                conflicts.append({
                    "code": "ENFORCED_NOT_AVAILABLE_AT_DECISION",
                    "detail": "the use claim names revision %s, whose "
                              "availability at %s is established only "
                              "from %s, after the %s booking"
                              % (enf["revision"], point, s["available_at"],
                                 payload["booked_at"])})
                break
        if enf.get("contradicted"):
            conflicts.append({
                "code": "ENFORCEMENT_STATEMENT_CONTRADICTS_PAYLOAD",
                "detail": "a valid EnforcementStatement for this "
                          "execution names a different revision than "
                          "the payload's use claim"})
    return conflicts


# ------------------------------------------------------------------ policy
def policy_dependence(findings):
    eff = findings["effective"]["label"]
    rec = findings["received"]["label"]
    ava = findings["available"]["label"]
    enf = findings["enforced"]["label"]
    unresolved = [name for name, val in
                  (("effective", eff), ("received", rec),
                   ("available", ava), ("enforced", enf))
                  if val in ("INDETERMINATE", "UNCERTAIN_INTERVAL")]
    diffs = []
    if eff != enf:
        diffs.append("effective (%s) != enforced (%s)" % (eff, enf))
    if ava != enf:
        diffs.append("available (%s) != enforced (%s)" % (ava, enf))
    if rec != enf:
        diffs.append("received (%s) != enforced (%s)" % (rec, enf))
    if not diffs and not unresolved:
        return ("NONE: all four derived revisions agree (rev %s); no "
                "governing-basis choice changes any conclusion" % enf)
    parts = []
    if diffs:
        parts.append("POLICY_REQUIRED: distinguishing the derived "
                     "revisions matters -- " + "; ".join(diffs) +
                     " -- and which revision governs can only be settled "
                     "under a declared governing basis (policy), not by "
                     "the evidence alone")
    if unresolved:
        parts.append("UNRESOLVED_ON_EVIDENCE: %s finding(s) are %s; a "
                     "policy choice does not substitute for the missing "
                     "or timing-uncertain evidence"
                     % (", ".join(unresolved),
                        "/".join(sorted(set(
                            findings[n]["label"] for n in unresolved)))))
    return "; ".join(parts)


# ------------------------------------------------------------------ evaluate
def evaluate(fixture: dict) -> dict:
    # Integrity gate (corrected copy): evidence is validated BEFORE
    # any finding is derived. Raises EvidenceIntegrityError on hard
    # failures; the validation report is attached to the result.
    integrity = validate_evidence_integrity(fixture)
    receipts = fixture.get("execution_receipts") or []
    payload = receipt_payload(receipts[0])
    booking_time = payload["booked_at"]
    enforcement_point = payload.get("enforcement_point")
    enforcing_service = payload.get("enforcing_service")

    join = Join(fixture)
    findings = {
        "effective": effective_finding(join, booking_time),
        "received": received_finding(join, booking_time, enforcing_service),
        "available": available_finding(join, booking_time, enforcement_point),
        "enforced": enforced_finding(join),
    }
    conflicts = find_conflicts(join, findings, payload)

    provenance = []
    for kind, family, field in (
            ("ReceiptStatement", "receipt_statements", "received_at"),
            ("AvailabilityStatement", "availability_statements",
             "available_at"),
            ("EnforcementStatement", "enforcement_statements",
             "executed_at")):
        for s in join.valid[family]:
            ex = existence(s)
            provenance.append({
                "statement_type": kind,
                "revision_id": s["revision_id"],
                "enforcement_point": s.get("enforcement_point"),
                "receiving_service": s.get("receiving_service"),
                "asserted_time": s[field],
                "issued_at": s["issued_at"],
                "ack_temporality": ack_temporality(s[field], s["issued_at"]),
                "event_timing_confidence": interval_confidence(
                    s, field, booking_time),
                "existence_confidence": ex["existence_confidence"],
                "existed_by": ex["existed_by"],
                "authentication": s.get("authentication",
                                        "unsigned [SIM: digest only]"),
            })
    provenance.sort(key=lambda p: (p["statement_type"], p["revision_id"],
                                   p["asserted_time"], p["issued_at"],
                                   str(p["enforcement_point"]),
                                   str(p["receiving_service"])))
    notes_bits = []
    if findings["received"]["other_receiving_services"]:
        notes_bits.append(
            "ReceiptStatements also name other receiving service(s) %s; "
            "those do not establish receipt by the enforcing service"
            % findings["received"]["other_receiving_services"])
    supp = findings["available"]["supplementary_availability_by_point"]
    if supp:
        notes_bits.append(
            "supplementary availability at other enforcement point(s): %s "
            "(the executing point governs the available finding)" % supp)
    if join.inconsistent:
        notes_bits.append(
            "inconsistent evidence excluded: %s"
            % ["%s rev %s (%s)" % (i["family"], i["revision_id"], i["reason"])
               for i in join.inconsistent])
    if join.duplicate_notes:
        notes_bits.append("issuer-history duplicates: %s"
                          % join.duplicate_notes)
    comp_invalid = sorted({r for f in findings.values()
                           for r in f.get("completeness_invalidations",
                                          [])})
    if comp_invalid:
        notes_bits.append("completeness invalidated: %s" % comp_invalid)
    if conflicts:
        notes_bits.append("conflicting assertions: %s"
                          % [c["code"] for c in conflicts])
    temps = sorted({p["ack_temporality"] for p in provenance})
    if provenance:
        notes_bits.append("statement ack_temporality values present: %s"
                          % temps)
    notes_bits.append(
        "event-time eps: asserted-only %ds [SIM study constant]; anchors "
        "bound existence only (design rule R5)"
        % ASSERTED_EPS_SECONDS)
    return {
        "integrity_validation": integrity,
        "scenario_id": fixture.get("scenario_id"),
        "scenario": fixture.get("scenario"),
        "booking_at": booking_time,
        "booking_time_source": "execution receipt committed canonical "
                               "payload field booked_at",
        "booked_destination": payload["booked_destination"]["value"],
        "enforcement_point": enforcement_point,
        "enforcing_service": enforcing_service,
        "findings": findings,
        "effective_rev": findings["effective"]["label"],
        "received_rev": findings["received"]["label"],
        "available_rev": findings["available"]["label"],
        "enforced_rev": findings["enforced"]["label"],
        "enforced_grade": findings["enforced"]["grade"],
        "enforced_flags": findings["enforced"].get("flags", []),
        "enforced_availability_consistency": findings["enforced"].get(
            "availability_consistency"),
        "timing_confidence": {k: v["timing_confidence"]
                              for k, v in findings.items()},
        "inconsistent_evidence": join.inconsistent,
        "conflicted_revisions": join.conflicted_revisions,
        "duplicate_history_records": join.duplicate_notes,
        "conflicts": conflicts,
        "policy_dependence": policy_dependence(findings),
        "statement_provenance": provenance,
        "notes": "; ".join(notes_bits),
    }


def evaluate_with_ablation(fixture: dict, drop: str) -> dict:
    """Evaluate a deep copy with one evidence family removed, or with
    the payload use claim stripped (drop == 'use_claim').

    The entry point promises integrity of the SUPPLIED input, so
    the original fixture is validated BEFORE the transformation is
    applied, and the transformed fixture is then validated again
    inside evaluate(). Without the pre-transformation check, an
    ablation could launder an integrity failure in the input: the
    'time_evidence_ref' ablation recomputes each touched
    statement's digest, so a stale-digest edit to a receipt
    statement would be silently repaired and the ablated evaluation
    would return a finding from evidence evaluate() itself
    rejects; and dropping the edited family would remove the stale
    record altogether. Both paths raise on the original fixture
    first.
    """
    validate_evidence_integrity(fixture)
    clone = json.loads(json.dumps(fixture))
    if drop in STATEMENT_FAMILIES or drop in (
            "authorization_history", "completeness_assertions"):
        clone[drop] = []
    elif drop == "time_evidence_ref":
        for family in STATEMENT_FAMILIES:
            for s in clone.get(family, []):
                if s.get("time_evidence_ref"):
                    s["time_evidence_ref"] = None
                    s["digest"] = record_digest(s)
    elif drop == "use_claim":
        from common import build_receipt, receipt_payload as _rp
        old = clone["execution_receipts"][0]
        p = _rp(old)
        clone["execution_receipts"] = [build_receipt(
            receipt_id=old["id"], created_at=old["created_at"],
            booked_at=p["booked_at"],
            booked_destination=p["booked_destination"]["value"],
            execution_id=p["execution_id"], enforced_triple=None,
            enforcement_point=p["enforcement_point"],
            enforcing_service=p["enforcing_service"],
            referenced_triple=p.get("revision_reference"))]
        clone["enforcement_statements"] = []
    else:
        raise ValueError("unknown ablation target %r" % drop)
    return evaluate(clone)


# ------------------------------------------------------------------ CLI
CSV_COLUMNS = ["case", "kind", "effective_rev", "received_rev",
               "available_rev", "enforced_rev", "enforced_grade",
               "enforced_flags", "conflicts", "outcome"]


def matrix_row(result: dict, kind: str) -> dict:
    return {
        "case": result["scenario_id"],
        "kind": kind,
        "effective_rev": result["effective_rev"],
        "received_rev": result["received_rev"],
        "available_rev": result["available_rev"],
        "enforced_rev": result["enforced_rev"],
        "enforced_grade": result["enforced_grade"],
        "enforced_flags": ",".join(result.get("enforced_flags", [])),
        "conflicts": ",".join(c["code"] for c in result["conflicts"]),
        "outcome": "EVALUATED",
    }


def _evaluate_file(path, kind, structured, rows):
    fixture = json.loads(path.read_text())
    sid = fixture.get("scenario_id")
    try:
        result = evaluate(fixture)
    except EvidenceIntegrityError as exc:
        structured[sid] = {"scenario_id": sid, "kind": kind,
                           "outcome": "REJECTED_BY_INTEGRITY_GATE",
                           "error": "EvidenceIntegrityError",
                           "detail": str(exc)}
        rows.append({"case": sid, "kind": kind, "effective_rev": "",
                     "received_rev": "", "available_rev": "",
                     "enforced_rev": "", "enforced_grade": "",
                     "enforced_flags": "", "conflicts": "",
                     "outcome": "REJECTED_BY_INTEGRITY_GATE"})
        print("%s REJECTED_BY_INTEGRITY_GATE (%s)" % (sid, exc))
        return
    structured[sid] = result
    rows.append(matrix_row(result, kind))
    print("%s effective=%s received=%s available=%s enforced=%s "
          "grade=%s flags=%s conflicts=%s"
          % (sid, result["effective_rev"], result["received_rev"],
             result["available_rev"], result["enforced_rev"],
             result["enforced_grade"],
             ",".join(result.get("enforced_flags", [])) or "-",
             ",".join(c["code"] for c in result["conflicts"]) or "-"))


def main():
    fixtures_dir = ROOT / "fixtures"
    results_dir = ROOT / "results"
    results_dir.mkdir(exist_ok=True)
    structured = {"histories": {}, "controls": {}}
    rows = []
    for path in sorted(fixtures_dir.glob("f_*.json")):
        _evaluate_file(path, "history", structured["histories"], rows)
    for path in sorted((fixtures_dir / "controls").glob("*.json")):
        fixture = json.loads(path.read_text())
        kind = fixture.get("control_kind", "control")
        _evaluate_file(path, kind, structured["controls"], rows)
    (results_dir / "derived_results.json").write_text(
        json.dumps(structured, indent=2, sort_keys=True) + "\n")
    with open(results_dir / "RESULTS_MATRIX.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
        w.writeheader()
        for r in rows:
            w.writerow(r)
    print("derived %d histories and %d controls"
          % (len(structured["histories"]), len(structured["controls"])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
