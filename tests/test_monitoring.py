import unittest
from test_assessment import report
from quantumagility.monitoring import monitor

class MonitoringTests(unittest.TestCase):
    def setUp(self):
        self.a,self.b=report("tls"),report("lab")
        self.b["timestamp"]="2026-12-05T00:00:00+00:00"
        self.policy={"schema":"qa-readiness-policy-1","required":["default_hybrid"],"minimum_coverage":0,"minimum_score":0}
    def test_transition(self):
        r=monitor(self.a,self.b,self.policy)
        self.assertEqual(r["verdict"],"PASS")
        self.assertIn("policy_transition",{e["kind"] for e in r["events"]})
        self.assertIn("algorithm_observed",{e["kind"] for e in r["events"]})
    def test_reversed(self):
        with self.assertRaises(ValueError):
            monitor(self.b,self.a,self.policy)
    def test_sni(self):
        self.b["result"]["sni"]={"server_name":"different"}
        with self.assertRaises(ValueError):
            monitor(self.a,self.b,self.policy)
    def test_violation(self):
        self.b["result"]=self.a["result"]
        r=monitor(self.a,self.b,self.policy)
        self.assertEqual(r["verdict"],"FAIL")
        self.assertIn("policy_not_satisfied",{e["kind"] for e in r["events"]})
