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
    if source == "retrospective":
        worker = seal({"kind":"first_available_assertion","grant":GRANT,"change":issue["sha256"],
                       "worker":WORKER,"decision":DECISION,"asserter":PLATFORM,
                       "first_available":115 if early else 130,"issued":140,
                       "retained_through":140,
                       "scope":"complete_worker_view_for_grant"})
    elif source == "contemporaneous":
        worker = seal({"kind":"decision_snapshot","grant":GRANT,"change":issue["sha256"],
                       "worker":WORKER,"decision":DECISION,"asserter":PLATFORM,
                       "observed_at":T_DECISION,"issued":T_DECISION,
                       "state":"revoked" if early else "prior_only",
                       "scope":"complete_worker_view_for_grant"})
    else:
        raise ValueError("unknown evidence source")
    return {"prior_grant":prior,"issuer":issue,"boundary":boundary,"decision":decision,"baseline":baseline,"worker":worker}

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
        w = verify(member["worker"])
        require(w["grant"]==issue["grant"] and w["change"]==issue["sha256"] and
                w["worker"]==decision["worker"] and w["decision"]==decision["decision"] and
                w["asserter"]==PLATFORM and w.get("scope")=="complete_worker_view_for_grant",
                "worker evidence is not scoped to this decision, grant and issuer change")
        if w["kind"]=="first_available_assertion":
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
