import unittest
from test_assessment import report
from quantumagility.readiness_policy import evaluate

class PolicyTests(unittest.TestCase):
    def policy(self, **kw):
        return dict(schema="qa-readiness-policy-1",required=["default_hybrid"],minimum_coverage=0,minimum_score=0,**{}) | kw
    def test_pass(self):
        self.assertEqual(evaluate(report("lab"),self.policy())["verdict"],"PASS")
    def test_fail(self):
        self.assertEqual(evaluate(report("tls"),self.policy())["verdict"],"FAIL")
    def test_unknown(self):
        self.assertEqual(evaluate(report("tls"),self.policy(required=["hybrid_availability"]))["verdict"],"INCONCLUSIVE")
    def test_score_range(self):
        self.assertEqual(evaluate(report("tls"),self.policy(required=["symmetric_strength"],minimum_score=30))["verdict"],"INCONCLUSIVE")
    def test_invalid(self):
        for p in (self.policy(minimum_score=True),self.policy(required=["unknown"]),self.policy(required=[])):
            with self.assertRaises(ValueError):
                evaluate(report("tls"),p)
    def test_real_profiles(self):
        from quantumagility.profiles import evaluate as profile
        self.assertEqual(profile(report("lab"),"hybrid-default")["status"],"PASS")
        self.assertEqual(profile(report("tls"),"pq-readiness")["status"],"FAIL")
