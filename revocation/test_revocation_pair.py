import unittest
from run_revocation_pair import *

class RevocationPairTests(unittest.TestCase):
    def test_shared_evidence(self):
        for source in ("retrospective","contemporaneous"):
            p=pair(source)
            for field in ("prior_grant","issuer","boundary","decision","baseline","platform_correlation"):
                self.assertEqual(p["early"][field],p["late"][field])

    def test_matched_results(self):
        for source in ("retrospective","contemporaneous"):
            p=pair(source)
            a,b=evaluate(p["early"]),evaluate(p["late"])
            self.assertEqual(a["worker_available"],"revoked")
            self.assertEqual(b["worker_available"],"prior_active_revision_only")
            self.assertEqual({k:v for k,v in a.items() if k!="worker_available"},
                             {k:v for k,v in b.items() if k!="worker_available"})

    def test_ablation(self):
        for source in ("retrospective","contemporaneous"):
            for m in pair(source).values():
                full=evaluate(m)
                gone=evaluate({**m,"worker":None})
                self.assertEqual(gone["worker_available"],UNKNOWN)
                self.assertEqual({k:v for k,v in full.items() if k not in ("worker_available","worker_evidence")},
                                 {k:v for k,v in gone.items() if k not in ("worker_available","worker_evidence")})

    def test_no_proof_of_application_or_admission_policy(self):
        for source in ("retrospective","contemporaneous"):
            for m in pair(source).values():
                result=evaluate(m)
                self.assertFalse(result["historical_truth_independently_verified"])
                self.assertEqual(result["actual_application"],"not_established")
                self.assertEqual(result["admission_policy_verdict"],"not_evaluated")

    def test_tamper(self):
        member=make_member(True)
        member["worker"]["first_available"]=130
        with self.assertRaisesRegex(ValueError,"digest mismatch"):
            evaluate(member)

    def test_wrong_scope_even_when_resealed(self):
        for field,value in (("grant","issuer.example/other"),("worker","other"),("decision","other"),
                            ("asserter","boundary.example"),("scope","incomplete")):
            with self.subTest(field=field):
                member=make_member(True)
                member["worker"]=seal({**member["worker"],field:value})
                with self.assertRaises(ValueError):
                    evaluate(member)

    def test_inconsistent_route(self):
        member=make_member(True)
        member["worker"]=seal({**member["worker"],"first_available":105})
        with self.assertRaisesRegex(ValueError,"chronology"):
            evaluate(member)

    def test_late_record_not_contemporaneous(self):
        member=make_member(True,"contemporaneous")
        member["worker"]=seal({**member["worker"],"issued":140})
        with self.assertRaisesRegex(ValueError,"not a decision-time snapshot"):
            evaluate(member)

    def test_change_bound_to_correct_issuer(self):
        m=make_member(True)
        m["issuer"]=seal({**m["issuer"],"asserter":"other"})
        with self.assertRaisesRegex(ValueError,"issuer"):
            evaluate(m)

    def test_continuity_required(self):
        m=make_member(True)
        m["worker"]=seal({**m["worker"],"retained_through":119})
        with self.assertRaisesRegex(ValueError,"continuity"):
            evaluate(m)
        m=make_member(False)
        m["baseline"]=seal({**m["baseline"],"retained_through":119})
        with self.assertRaisesRegex(ValueError,"route"):
            evaluate(m)

    def test_platform_not_worker_is_asserter(self):
        for source in ("retrospective","contemporaneous"):
            m=make_member(True,source)
            m["worker"]=seal({**m["worker"],"asserter":WORKER})
            with self.assertRaisesRegex(ValueError,"scoped"):
                evaluate(m)

    def test_prior_grant_binding(self):
        m=make_member(True)
        m["prior_grant"]=seal({**m["prior_grant"],"time":79})
        with self.assertRaisesRegex(ValueError,"revocation"):
            evaluate(m)
        m=make_member(True)
        m["decision"]=seal({**m["decision"],"reported_used_digest":"wrong"})
        with self.assertRaisesRegex(ValueError,"decision binding"):
            evaluate(m)

    def test_logical_time_types(self):
        for value in (True,115.5,-1,"115"):
            m=make_member(True)
            m["worker"]=seal({**m["worker"],"first_available":value})
            with self.assertRaisesRegex(ValueError,"logical time"):
                evaluate(m)

    def test_unknown_evidence_not_negative_fact(self):
        m=make_member(False)
        del m["worker"]
        self.assertEqual(evaluate(m)["worker_available"],UNKNOWN)

    # --- Controls added after Tymofii Pidlisnyi's independent reproduction
    # (16 Dec 2026): the late snapshot carried the revocation digest even
    # though it asserted the worker saw only the prior revision. ---

    def test_late_snapshot_worker_record_has_no_revocation_digest(self):
        import json as _json
        for source in ("retrospective","contemporaneous"):
            m=make_member(False,source)
            self.assertNotIn(m["issuer"]["sha256"], _json.dumps(m["worker"],sort_keys=True))
            # The digest lives only in the platform-held correlation record.
            self.assertEqual(m["platform_correlation"]["change"], m["issuer"]["sha256"])
            self.assertEqual(m["platform_correlation"]["visibility"],
                             "platform_held_not_worker_visible")

    def test_contradictory_visibility_assertion_resealed(self):
        # Late snapshot resealed so its visible set includes the revocation
        # while its state still claims prior-only: must be refused.
        m=make_member(False,"contemporaneous")
        m["worker"]=seal({**m["worker"],
                          "visible_revisions":[{"revision":"r2","digest":m["issuer"]["sha256"]}]})
        with self.assertRaisesRegex(ValueError,"contradictory visibility"):
            evaluate(m)
        # Early snapshot claiming revoked while listing only the prior revision.
        m=make_member(True,"contemporaneous")
        m["worker"]=seal({**m["worker"],
                          "visible_revisions":[{"revision":"r1","digest":m["prior_grant"]["sha256"]}]})
        with self.assertRaisesRegex(ValueError,"contradictory visibility"):
            evaluate(m)
        # A worker record that smuggles the correlation digest back in.
        m=make_member(False,"contemporaneous")
        m["worker"]=seal({**m["worker"],"change":m["issuer"]["sha256"]})
        with self.assertRaisesRegex(ValueError,"platform correlation"):
            evaluate(m)

    def test_incorrect_grant_binding_in_correlation(self):
        for field,value in (("grant","issuer.example/other"),("change","0"*64),
                            ("decision","other"),("worker","other")):
            with self.subTest(field=field):
                m=make_member(True)
                m["platform_correlation"]=seal({**m["platform_correlation"],field:value})
                with self.assertRaises(ValueError):
                    evaluate(m)

    def test_recorded_timestamp_is_informational(self):
        # The platform_correlation record's `recorded` value is an asserted,
        # informational timestamp only. Resealing the record with any other
        # value -- earlier than the decision, equal to it, or far later --
        # must leave every finding unchanged: consistency between asserted
        # timestamps does not establish when the correlation occurred, and
        # no temporal finding may be derived from this field.
        for source in ("retrospective","contemporaneous"):
            for name,m in pair(source).items():
                baseline=evaluate(m)
                for recorded in (0,1,119,120,121,999999):
                    with self.subTest(source=source,member=name,recorded=recorded):
                        m2=copy.deepcopy(m)
                        m2["platform_correlation"]=seal({**m["platform_correlation"],
                                                         "recorded":recorded})
                        self.assertEqual(evaluate(m2),baseline)

    def test_missing_worker_evidence_binding(self):
        # Worker evidence without its platform correlation binding is refused,
        # not silently accepted; and worker evidence absent entirely stays
        # indeterminate rather than becoming a negative finding.
        m=make_member(True)
        del m["platform_correlation"]
        with self.assertRaisesRegex(ValueError,"missing platform correlation"):
            evaluate(m)
        m=make_member(True)
        del m["worker"]
        self.assertEqual(evaluate(m)["worker_available"],UNKNOWN)

if __name__=="__main__":
    unittest.main()
