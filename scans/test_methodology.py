from django.test import TestCase
from .methodology import evaluate,register,record_methods,MethodResult
from .models import Scan
class MethodTests(TestCase):
    def test_unknown_not_fail(self):
        self.assertEqual(evaluate("QA-TLS-001",{"version":"0.2.0","mode":"tls","result":{}})[0],"INCONCLUSIVE")
    def test_unknown_version(self):
        self.assertEqual(evaluate("QA-TLS-001",{"version":"future"})[0],"INCONCLUSIVE")
    def test_drill_incomplete(self):
        self.assertEqual(evaluate("QA-AGI-001",{"drill_version":"0.4.0","passed":True,"phases":[]})[0],"INCONCLUSIVE")
    def test_integrity(self):
        register()
        s=Scan.objects.create(mode="tls",target="localhost",evidence={"version":"0.2.0","mode":"tls","result":{}})
        record_methods(s)
        self.assertEqual(MethodResult.objects.count(),3)
        r=MethodResult.objects.first()
        self.assertTrue(r.verify())
        r.record["status"]="PASS"
        self.assertFalse(r.verify())
