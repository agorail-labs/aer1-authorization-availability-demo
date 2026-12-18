"""Synthetic evidence-sufficiency example, not an APS implementation."""
import copy
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
GRANT = "issuer.example/grant-1"
ISSUER = "issuer.example"
BOUNDARY = "boundary.example"
PLATFORM = "platform.example"
WORKER = "platform.example/worker-1"
DECISION = "decision-1"
# Exact logical times on one synthetic timeline, not live clock measurements.
T_EFFECT, T_ACCEPT, T_DECISION = 100, 110, 120
UNKNOWN = "indeterminate"

def digest(record):
    return hashlib.sha256(json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()

def seal(record):
    record = dict(record)
    record.pop("sha256", None)
    return {**record, "sha256": digest(record)}

def verify(record):
    if record.get("sha256") != digest({k: v for k, v in record.items() if k != "sha256"}):
        raise ValueError("content digest mismatch")
    return record

def require(condition, message):
    if not condition:
        raise ValueError(message)

def logical_time(record, *fields):
    for field in fields:
        require(type(record.get(field)) is int and record[field] >= 0,
                "logical time must be a nonnegative integer")


def make_member(early, source="retrospective"):
    prior = seal({"kind":"active_grant","grant":GRANT,"revision":"r1",
                  "status":"active","time":80,"asserter":ISSUER})
    issue = seal({"kind":"terminal_revocation","grant":GRANT,"revision":"r2",
                  "prior_revision":"r1","prior_digest":prior["sha256"],"status":"revoked","time":T_EFFECT,"asserter":ISSUER})
    boundary = seal({"kind":"accepted_revocation","grant":GRANT,"change":issue["sha256"],
                     "time":T_ACCEPT,"asserter":BOUNDARY})
    decision = seal({"kind":"reported_decision","grant":GRANT,"decision":DECISION,
                     "worker":WORKER,"time":T_DECISION,"asserter":PLATFORM,"reported_used":"r1",
                     "reported_used_digest":prior["sha256"],
                     "reported_outcome":"allow","actual_execution":"not_established"})
    baseline = seal({"kind":"prior_available","grant":GRANT,"revision":"r1",
                     "worker":WORKER,"time":90,"retained_through":T_DECISION,"issued":140,
                     "revision_digest":prior["sha256"],"asserter":PLATFORM})
    # Platform-held correlation reference. This record is the platform's own
    # index entry binding the worker evidence to the issuer change it is
    # about. It is NOT part of the worker's view: a worker that never saw
    # the revocation is not shown its digest by being correlated with it.
    # The record's `recorded` value is the platform's own asserted logical
    # timestamp. It is INFORMATIONAL ONLY: the evaluator deliberately does
    # not read it, no finding depends on it, and consistency between
    # asserted timestamps in these records does not establish when the
    # correlation actually occurred. Independently verified event timing
    # would require evidence of a different kind, which this example does
    # not carry. (Clarified 18 December 2026 following Tymofii Pidlisnyi's
    # code review of this correction; see README.)
    correlation = seal({"kind":"platform_correlation","grant":GRANT,
                        "change":issue["sha256"],"worker":WORKER,"decision":DECISION,
                        "asserter":PLATFORM,"recorded":140,
                        "visibility":"platform_held_not_worker_visible"})
    if source == "retrospective":
        worker = seal({"kind":"first_available_assertion","grant":GRANT,
                       "revision":"r2",
                       "worker":WORKER,"decision":DECISION,"asserter":PLATFORM,
                       "first_available":115 if early else 130,"issued":140,
                       "retained_through":140,
                       "scope":"complete_worker_view_for_grant"})
    elif source == "contemporaneous":
        visible = ([{"revision":"r2","digest":issue["sha256"]}] if early
                   else [{"revision":"r1","digest":prior["sha256"]}])
        worker = seal({"kind":"decision_snapshot","grant":GRANT,
                       "worker":WORKER,"decision":DECISION,"asserter":PLATFORM,
                       "observed_at":T_DECISION,"issued":T_DECISION,
                       "state":"revoked" if early else "prior_only",
                       "visible_revisions":visible,
                       "scope":"complete_worker_view_for_grant"})
    else:
        raise ValueError("unknown evidence source")
    return {"prior_grant":prior,"issuer":issue,"boundary":boundary,"decision":decision,"baseline":baseline,"worker":worker,"platform_correlation":correlation}

def evaluate(member):
    prior, issue, boundary, decision, baseline = (verify(member[k]) for k in
        ("prior_grant","issuer","boundary","decision","baseline"))
    for record in (prior, issue, boundary, decision, baseline):
        logical_time(record, "time")
    logical_time(baseline, "retained_through", "issued")
    require(prior["kind"]=="active_grant" and prior["asserter"]==ISSUER and
            prior["grant"]==GRANT and prior["revision"]=="r1" and
            prior["status"]=="active", "wrong prior grant")
    require(issue["kind"]=="terminal_revocation" and issue["asserter"]==ISSUER and
            issue["grant"]==GRANT and issue["status"]=="revoked" and issue["revision"]=="r2" and
            issue["prior_revision"]==prior["revision"] and issue["prior_digest"]==prior["sha256"],
            "wrong revocation object or issuer")
    require(boundary["kind"]=="accepted_revocation" and boundary["asserter"]==BOUNDARY and
            boundary["grant"]==issue["grant"] and boundary["change"]==issue["sha256"], "wrong boundary binding")
    require(decision["kind"]=="reported_decision" and decision["grant"]==issue["grant"] and
            decision["worker"]==WORKER and decision["decision"]==DECISION and
            decision["asserter"]==PLATFORM and decision["reported_used"]==prior["revision"] and
            decision["reported_used_digest"]==prior["sha256"] and
            decision["reported_outcome"]=="allow" and decision["actual_execution"]=="not_established",
            "wrong decision binding")
    require(baseline["kind"]=="prior_available" and baseline["grant"]==issue["grant"] and
            baseline["revision"]==issue["prior_revision"] and baseline["revision_digest"]==prior["sha256"] and
            baseline["asserter"]==PLATFORM and baseline["worker"]==WORKER and
            prior["time"] <= baseline["time"] < issue["time"] <= boundary["time"] <= decision["time"]
            <= baseline["retained_through"] <= baseline["issued"],
            "inconsistent modeled route")
    worker_status, evidence_kind = UNKNOWN, "absent"
    if member.get("worker") is not None:
        require(member.get("platform_correlation") is not None,
                "missing platform correlation for worker evidence")
        c = verify(member["platform_correlation"])
        # NOTE: c["recorded"] is intentionally not consulted here. It is an
        # asserted, informational timestamp (see make_member); using it to
        # support any temporal finding would overclaim, because nothing in
        # this evidence independently establishes when the correlation
        # actually occurred. test_recorded_timestamp_is_informational pins
        # this: findings are invariant under any resealed `recorded` value.
        require(c["kind"]=="platform_correlation" and c["asserter"]==PLATFORM and
                c["grant"]==issue["grant"] and c["change"]==issue["sha256"] and
                c["worker"]==decision["worker"] and c["decision"]==decision["decision"] and
                c["visibility"]=="platform_held_not_worker_visible",
                "platform correlation does not bind this grant, change and decision")
        w = verify(member["worker"])
        require("change" not in w,
                "worker record carries a platform correlation reference as if worker-visible")
        require(w["grant"]==issue["grant"] and
                w["worker"]==decision["worker"] and w["decision"]==decision["decision"] and
                w["asserter"]==PLATFORM and w.get("scope")=="complete_worker_view_for_grant",
                "worker evidence is not scoped to this decision and grant")
        if w["kind"]=="first_available_assertion":
            require(w.get("revision")=="r2", "retrospective assertion names the wrong revision")
            logical_time(w, "first_available", "issued", "retained_through")
            require(boundary["time"] <= w["first_available"] <= w["retained_through"] <= w["issued"] and
                    w["issued"] > decision["time"] and w["retained_through"] >= decision["time"],
                    "inconsistent retrospective chronology or insufficient continuity")
            worker_status = "revoked" if w["first_available"] <= decision["time"] else "prior_active_revision_only"
            evidence_kind = "retrospective_assertion"
        elif w["kind"]=="decision_snapshot":
            logical_time(w, "observed_at", "issued")
            require(w["observed_at"]==w["issued"]==decision["time"], "not a decision-time snapshot")
            require(w["state"] in ("revoked","prior_only"), "unknown snapshot state")
            expected_visible = ([{"revision":"r2","digest":issue["sha256"]}]
                                if w["state"]=="revoked"
                                else [{"revision":"r1","digest":prior["sha256"]}])
            require(w.get("visible_revisions")==expected_visible,
                    "contradictory visibility assertion: snapshot state does not match the revisions it lists as visible")
            worker_status = "revoked" if w["state"]=="revoked" else "prior_active_revision_only"
            evidence_kind = "synthetic_contemporaneous_snapshot"
        else:
            raise ValueError("unsupported evidence")
    return {"issuer_effective":"revoked","boundary_accepted":"revoked",
            "worker_available":worker_status,"worker_evidence":evidence_kind,
            "reported_used":decision["reported_used"],"reported_outcome":decision["reported_outcome"],
            "actual_application":"not_established","historical_truth_independently_verified":False,
            "admission_policy_verdict":"not_evaluated"}

def pair(source):
    early, late = make_member(True,source), make_member(False,source)
    require({k:v for k,v in early.items() if k!="worker"} ==
            {k:v for k,v in late.items() if k!="worker"}, "shared evidence differs")
    return {"early":early,"late":late}

def main():
    fixture = {source:pair(source) for source in ("retrospective","contemporaneous")}
    loaded = json.loads((HERE/"fixture.json").read_text())
    require(loaded == fixture, "fixture drift")
    result = {}
    for source, members in loaded.items():
        result[source] = {name:evaluate(member) for name,member in members.items()}
        result[source]["removed"] = {name:evaluate({**member,"worker":None})
                                      for name,member in members.items()}
    print(json.dumps(result,indent=2,sort_keys=True))

if __name__ == "__main__":
    main()
