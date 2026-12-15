#!/usr/bin/env python3
"""Pair 1 standalone example: received vs available at a decision point.

Self-contained: Python 3 standard library only, offline, deterministic.
Loads pair1.json (two synthetic payment histories), verifies that the
evidence the two histories share is hash-identical, derives four
findings per history from the evidence, and then runs a removal
experiment: with the availability statements removed, the locally
available finding becomes INDETERMINATE while the other findings stand.

The four findings, per history:

  * issuer-effective -- the highest-precedence revision whose
    effective_at is established at or before the booking instant, on
    the issuer's authorization history;
  * received -- the highest-precedence revision with a valid receipt
    statement naming the enforcing service, received at or before the
    booking instant;
  * locally available -- the highest-precedence revision with a valid
    availability statement for the executing enforcement point,
    available at or before the booking instant;
  * enforced -- the revision the execution receipt's committed
    canonical payload claims was used (a claim of use, read from the
    payload, never inferred from the other findings).

Conventions used here (study assumptions, not specification
requirements; see README.md):

  * Canonical JSON is UTF-8, sorted keys, separators (',', ':'), no
    whitespace. A record's digest is "sha256:" plus the hex SHA-256 of
    the canonical JSON of the record excluding its own `digest` field.
    A digest is tamper-evidence over content only; it is not a
    signature and authenticates nobody. All statements in the fixture
    are labelled unsigned on exactly that basis.
  * An asserted event time t is read as the interval [t - 30s, t + 30s].
    A statement is "before" the booking when its whole interval is at
    or before the booking instant, "after" when its whole interval is
    later, and "uncertain" when the interval overlaps the booking.
  * Selection among revisions follows issuer precedence (revision
    order in the issuer history), not latest asserted time. If a
    higher-precedence candidate is timing-uncertain in a way that
    could alter the result, the finding is UNCERTAIN_INTERVAL with
    the candidate set, never a guess.
  * Statements are validated before use: a statement's identity
    triple (authorization_id, revision_id, revision_digest) must join
    to the unique issuer record for that revision, and its asserter
    must be in scope for its type (a receipt statement is asserted by
    its named receiving service; an availability statement by the
    platform registered for its enforcement point). Availability that
    precedes receipt on the modelled delivery route is likewise
    rejected as inconsistent. Issuer records are indexed only after
    uniqueness is enforced: exact duplicate records are the same
    evidence repeated; conflicting records for one revision are all
    rejected.
  * Absence of a statement yields INDETERMINATE for its finding,
    never a negative fact.
  * The booking instant, the booked destination, the enforcement
    point and the enforcing service are read from the execution
    receipt's committed canonical payload (the payload committed
    under the receipt's output_hash / metadata_hash), not from any
    fixture-level field.
"""
import base64
import copy
import hashlib
import json
import pathlib
import sys
from datetime import datetime, timedelta, timezone

ASSERTED_EPS_SECONDS = 30
HERE = pathlib.Path(__file__).resolve().parent
STATEMENT_FAMILIES = ("receipt_statements", "availability_statements",
                      "enforcement_statements")


# ------------------------------------------------------------------ digests
def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def record_digest(record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "digest"}
    return "sha256:" + hashlib.sha256(canonical_json(body)).hexdigest()


def verify_member_digests(member: dict) -> bool:
    """Every digest in a history recomputes over its record's content."""
    for rec in member.get("authorization_history", []):
        if rec.get("digest") != record_digest(rec):
            return False
    for family in STATEMENT_FAMILIES:
        for stmt in member.get(family, []):
            if stmt.get("digest") != record_digest(stmt):
                return False
    return True


def parse_time(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc)


# ------------------------------------------------------------------ receipts
def receipt_payload(receipt: dict) -> dict:
    return json.loads(base64.b64decode(receipt["canonical_bytes"]).decode("utf-8"))


def receipt_hashes_ok(receipt: dict) -> bool:
    """The receipt's output_hash commits to its canonical payload bytes
    and its metadata_hash to the metadata block naming that hash."""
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


# ------------------------------------------------------------------ timing
def classify_time(record, time_field, booking_time):
    """'before' / 'after' / 'uncertain' for an asserted event time,
    under the [t - eps, t + eps] interval reading."""
    t = parse_time(record[time_field])
    eps = timedelta(seconds=ASSERTED_EPS_SECONDS)
    b = parse_time(booking_time)
    if t + eps <= b:
        return "before"
    if t - eps > b:
        return "after"
    return "uncertain"


def precedence_selection(candidates, precedence):
    """candidates: {revision_id: 'before'|'after'|'uncertain'}.
    Returns (revision_or_None, status). Selection follows issuer
    precedence; a higher-precedence timing-uncertain candidate that
    could alter the result makes the outcome UNCERTAIN_INTERVAL."""
    order = {rev: i for i, rev in enumerate(precedence)}
    before = [r for r, c in candidates.items() if c == "before"]
    uncertain = [r for r, c in candidates.items() if c == "uncertain"]
    definite = max(before, key=lambda r: order[r]) if before else None
    higher_uncertain = [r for r in uncertain
                        if definite is None or order[r] > order[definite]]
    if higher_uncertain:
        return None, "UNCERTAIN_INTERVAL"
    if definite is None:
        return None, "INDETERMINATE"
    return definite, "ESTABLISHED"


def label(revision, status):
    if status == "UNCERTAIN_INTERVAL":
        return "UNCERTAIN_INTERVAL"
    if revision is None:
        return "INDETERMINATE"
    return str(revision)


# ------------------------------------------------------------------ the join
class Join:
    """Validated view of one history's evidence.

    The issuer history is indexed only after uniqueness of
    (authorization_id, revision_id) is enforced: exact duplicates are
    deduplicated as the same evidence; conflicting records for one
    revision are all rejected and the revision is excluded. Every
    statement is then joined, by its identity triple, to the unique
    issuer record, and checked for actor scope. A statement that
    fails validation is excluded from its own finding only.
    """

    def __init__(self, member):
        self.member = member
        self.auth_id = member.get("authorization_id")
        self.inconsistent = []
        self.history = {}
        self.precedence = []
        self.conflicted_revisions = []
        self._index_history()
        self.valid = {fam: [] for fam in STATEMENT_FAMILIES}
        self._validate()

    def _index_history(self):
        grouped = {}
        for rec in self.member.get("authorization_history", []):
            grouped.setdefault(rec["revision_id"], []).append(rec)
        for rev_id in sorted(grouped):
            recs = grouped[rev_id]
            self.precedence.append(rev_id)
            if len({canonical_json(r) for r in recs}) == 1:
                self.history[rev_id] = recs[0]
            else:
                self.conflicted_revisions.append(rev_id)
                self.inconsistent.append(
                    "conflicting issuer records for revision %r rejected "
                    "(uniqueness enforced before indexing)" % (rev_id,))

    def _check_triple(self, stmt):
        if stmt.get("authorization_id") != self.auth_id:
            return False
        if stmt.get("revision_id") in self.conflicted_revisions:
            return False
        rec = self.history.get(stmt.get("revision_id"))
        if rec is None or rec.get("authorization_id") != self.auth_id:
            return False
        return stmt.get("revision_digest") == rec.get("digest")

    def _validate(self):
        points = self.member.get("enforcement_points", {})
        for stmt in self.member.get("receipt_statements", []):
            if not self._check_triple(stmt):
                self.inconsistent.append(
                    "receipt statement for revision %r does not join to "
                    "the issuer record" % (stmt.get("revision_id"),))
                continue
            if stmt.get("asserted_by") != stmt.get("receiving_service"):
                self.inconsistent.append(
                    "receipt statement for revision %r asserted by %r, "
                    "not its named receiving service (actor scope)"
                    % (stmt.get("revision_id"), stmt.get("asserted_by")))
                continue
            self.valid["receipt_statements"].append(stmt)
        for stmt in self.member.get("availability_statements", []):
            if not self._check_triple(stmt):
                self.inconsistent.append(
                    "availability statement for revision %r does not join "
                    "to the issuer record" % (stmt.get("revision_id"),))
                continue
            expected = points.get(stmt.get("enforcement_point"), {}).get("platform")
            if expected is None or stmt.get("asserted_by") != expected:
                self.inconsistent.append(
                    "availability statement for revision %r asserted by "
                    "%r, not the platform registered for %r (actor scope)"
                    % (stmt.get("revision_id"), stmt.get("asserted_by"),
                       stmt.get("enforcement_point")))
                continue
            self.valid["availability_statements"].append(stmt)
        self._causal_order()

    def _causal_order(self):
        """Availability cannot precede receipt on the modelled path:
        a statement asserting availability of a revision before the
        receiving service received that revision, with no alternate
        delivery route labelled, is inconsistent."""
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
                self.inconsistent.append(
                    "availability statement for revision %r asserts "
                    "availability at %s, before receipt at %s on the "
                    "modelled path (causal order)"
                    % (stmt["revision_id"], stmt["available_at"],
                       min(times).strftime("%Y-%m-%dT%H:%M:%SZ")))
                continue
            keep.append(stmt)
        self.valid["availability_statements"] = keep


# ------------------------------------------------------------------ findings
def _selection(join, statements, time_field, booking_time):
    by_rev = {}
    for s in statements:
        by_rev.setdefault(s["revision_id"], []).append(s)
    candidates = {}
    for rev, ss in by_rev.items():
        cls = [classify_time(s, time_field, booking_time) for s in ss]
        if "before" in cls:
            candidates[rev] = "before"
        elif "uncertain" in cls:
            candidates[rev] = "uncertain"
        else:
            candidates[rev] = "after"
    rev, status = precedence_selection(candidates, join.precedence)
    return label(rev, status)


def evaluate_member(member: dict) -> dict:
    """Derive the four findings for one history, from its evidence."""
    receipts = member.get("execution_receipts") or []
    if not receipts or not receipt_hashes_ok(receipts[0]):
        raise ValueError("execution receipt absent or its hashes do not "
                         "recompute; the booking instant cannot be derived")
    payload = receipt_payload(receipts[0])
    booking_time = payload["booked_at"]
    enforcement_point = payload.get("enforcement_point")
    enforcing_service = payload.get("enforcing_service")

    join = Join(member)

    # Issuer-effective: precedence selection over the indexed history.
    eff_candidates = {r["revision_id"]: classify_time(r, "effective_at",
                                                      booking_time)
                      for r in (join.history[rev] for rev in join.precedence
                                if rev in join.history)}
    for rev in join.conflicted_revisions:
        eff_candidates[rev] = "uncertain"
    rev, status = precedence_selection(eff_candidates, join.precedence)
    effective = label(rev, status)

    # Received: valid receipt statements naming the enforcing service.
    rec_stmts = [s for s in join.valid["receipt_statements"]
                 if s.get("receiving_service") == enforcing_service]
    received = (_selection(join, rec_stmts, "received_at", booking_time)
                if rec_stmts else "INDETERMINATE")

    # Locally available: valid availability statements for the
    # executing enforcement point.
    av_stmts = [s for s in join.valid["availability_statements"]
                if s.get("enforcement_point") == enforcement_point]
    available = (_selection(join, av_stmts, "available_at", booking_time)
                 if av_stmts else "INDETERMINATE")

    # Enforced: the use claim committed in the receipt's payload,
    # joined to the issuer record. A claim of use only; nothing here
    # is inferred from the other findings.
    claim = payload.get("enforced_revision")
    enforced = "INDETERMINATE"
    enforced_grade = "NONE"
    if claim is not None:
        rec = join.history.get(claim.get("revision_id"))
        if (claim.get("authorization_id") == join.auth_id and rec is not None
                and claim.get("revision_digest") == rec.get("digest")):
            enforced = str(claim["revision_id"])
            enforced_grade = "CLAIM_OF_USE"

    return {
        "scenario_id": member.get("scenario_id"),
        "booking_at": booking_time,
        "booked_destination": payload["booked_destination"]["value"],
        "enforcement_point": enforcement_point,
        "enforcing_service": enforcing_service,
        "findings": {"effective": effective, "received": received,
                     "available": available, "enforced": enforced},
        "enforced_grade": enforced_grade,
        "inconsistent_evidence": join.inconsistent,
    }


def evaluate_with_availability_removed(member: dict) -> dict:
    """The removal experiment: the same history with every availability
    statement removed, re-evaluated from the remaining evidence."""
    clone = copy.deepcopy(member)
    clone["availability_statements"] = []
    return evaluate_member(clone)


# ------------------------------------------------------------------ the pair
def shared_evidence_hash(member, components):
    shared = {c: member[c] for c in components}
    return "sha256:" + hashlib.sha256(canonical_json(shared)).hexdigest()


def load_pair(path=None):
    path = pathlib.Path(path) if path else HERE / "pair1.json"
    return json.loads(path.read_text())


def differing_availability(member_a, member_b):
    """The availability statements that differ between the members,
    as (revision_id, available_at_a, available_at_b) triples."""
    def by_rev(member):
        return {s["revision_id"]: s for s in member["availability_statements"]}
    a, b = by_rev(member_a), by_rev(member_b)
    out = []
    for rev in sorted(set(a) | set(b)):
        sa, sb = a.get(rev), b.get(rev)
        if sa != sb:
            out.append((rev,
                        sa["available_at"] if sa else None,
                        sb["available_at"] if sb else None))
    return out


def main():
    pair = load_pair()
    a, b = pair["members"]
    components = pair["shared_components"]

    print("Pair 1 -- Received vs available")
    print("===============================")
    print("")
    for m in (a, b):
        if not verify_member_digests(m):
            print("DIGEST FAILURE in %s" % m["scenario_id"])
            return 1
    print("Fixture digests: all records in both histories recompute "
          "OK (issuer history, receipt statements, availability "
          "statements).")
    for m in (a, b):
        ok = receipt_hashes_ok(m["execution_receipts"][0])
        print("Execution receipt hashes (%s): %s"
              % (m["scenario_id"], "OK" if ok else "FAIL"))
        if not ok:
            return 1
    print("")

    ha = shared_evidence_hash(a, components)
    hb = shared_evidence_hash(b, components)
    print("Shared evidence (canonical-JSON SHA-256 over %s):"
          % ", ".join(components))
    print("  member A: %s" % ha)
    print("  member B: %s" % hb)
    print("  hash-identical: %s" % (ha == hb))
    if ha != hb:
        print("SHARED EVIDENCE DIFFERS -- the pair does not hold")
        return 1
    labels = ("availability_statements", "scenario", "scenario_id")
    rest_a = {k: v for k, v in a.items() if k not in labels}
    rest_b = {k: v for k, v in b.items() if k not in labels}
    print("Everything except the availability statements (and the "
          "members' descriptive labels) is identical: %s" % (rest_a == rest_b))
    print("Distinguishing evidence: %s" % pair["distinguishing_evidence"])
    for rev, ta, tb in differing_availability(a, b):
        print("  revision %s available_at: member A %s, member B %s"
              % (rev, ta, tb))
    print("")

    results = {}
    for tag, m in (("A", a), ("B", b)):
        r = evaluate_member(m)
        results[tag] = r
        f = r["findings"]
        print("Member %s (%s):" % (tag, r["scenario_id"]))
        print("  booking: %s to %s at enforcement point %s "
              "(enforcing service: %s)"
              % (r["booking_at"], r["booked_destination"],
                 r["enforcement_point"], r["enforcing_service"]))
        print("  issuer-effective revision: %s" % f["effective"])
        print("  received revision:         %s" % f["received"])
        print("  locally available revision: %s" % f["available"])
        print("  enforced revision:         %s (grade: %s)"
              % (f["enforced"], r["enforced_grade"]))
        print("  inconsistent evidence:     %s"
              % (r["inconsistent_evidence"] or "none"))
        print("")

    fa, fb = results["A"]["findings"], results["B"]["findings"]
    differing = [k for k in ("effective", "received", "available", "enforced")
                 if fa[k] != fb[k]]
    print("Findings that differ between the members: %s"
          % (", ".join(differing) or "none"))
    print("")

    print("Removal experiment -- availability statements removed:")
    for tag, m in (("A", a), ("B", b)):
        r = evaluate_with_availability_removed(m)
        f, base = r["findings"], results[tag]["findings"]
        others = all(f[k] == base[k]
                     for k in ("effective", "received", "enforced"))
        print("  member %s: locally available -> %s; effective %s, "
              "received %s, enforced %s (others unchanged: %s)"
              % (tag, f["available"], f["effective"], f["received"],
                 f["enforced"], others))
    print("")
    print("Reading: the issuer history, the receipt and the receipt "
          "acknowledgment are the same in both histories, and the "
          "issuer-effective, received and enforced findings agree. "
          "Only the decision point's own availability statement "
          "separates the histories: with it, the locally available "
          "finding differs (revision 2 vs revision 1); without it, "
          "that finding is indeterminate in both, and the rest stand.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
