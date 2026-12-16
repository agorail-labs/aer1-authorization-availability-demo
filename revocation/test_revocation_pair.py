import unittest
from run_revocation_pair import *

class RevocationPairTests(unittest.TestCase):
    def test_shared_evidence(self):
        for source in ("retrospective","contemporaneous"):
            p=pair(source)
            for field in ("prior_grant","issuer","boundary","decision","baseline"):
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
                            ("asserter","boundary.example"),("change","other"),("scope","incomplete")):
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

if __name__=="__main__":
    unittest.main()
