import unittest,json
from pathlib import Path
from assessment import score,criterion,assess
class AssessmentTests(unittest.TestCase):
    def test_unknown(self):
        r=score([criterion("x",100,None,"")])
        self.assertIsNone(r["score_on_measured"])
        self.assertEqual(r["possible_score_range"],[0,100])
    def test_partial(self):
        r=score([criterion("x",20,1,""),criterion("y",80,None,"")])
        self.assertEqual(r["coverage_percent"],20)
        self.assertEqual(r["possible_score_range"],[20,100])
    def test_real_tls(self):
        r=assess(json.loads(Path("reports/tls-v02.json").read_text()))
        self.assertEqual(r["quantum_readiness"]["possible_score_range"],[10,40])
    def test_real_ssh(self):
        r=assess(json.loads(Path("reports/ssh-v02.json").read_text()))
        self.assertEqual(r["crypto_agility"]["coverage_percent"],0)
    def test_real_lab(self):
        r=assess(json.loads(Path("reports/lab-v02.json").read_text()))
        self.assertEqual(r["quantum_readiness"]["coverage_percent"],100)
