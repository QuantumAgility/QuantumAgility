import unittest
from unittest.mock import patch
from quantumagility.profiles import evaluate

class ProfileTests(unittest.TestCase):
    def test_unknown_profile(self):
        with self.assertRaises(ValueError):
            evaluate({}, "unknown")

    def test_fail_closed(self):
        for values, expected in [((1,1),"PASS"), ((1,None),"INCONCLUSIVE"), ((0,None),"FAIL")]:
            criteria = [{"name": n, "value": v, "evidence": None} for n,v in zip(("hybrid_availability","default_hybrid"),values)]
            with patch("quantumagility.profiles.assess", return_value={"quantum_readiness":{"criteria":criteria}}):
                self.assertEqual(evaluate({}, "hybrid-default")["status"], expected)
