from django.test import TestCase
from scans.models import Scan
from scans.audit import record_scan,digest
class AuditTests(TestCase):
    def test_canonical(self):
        self.assertEqual(digest({"b":2,"a":1}),digest({"a":1,"b":2}))
    def test_tamper(self):
        s=Scan.objects.create(mode="tls",target="localhost",evidence={"version":"test"})
        r=record_scan(s)
        self.assertTrue(r.verify())
        s.evidence={"version":"changed"}
        s.save()
        self.assertFalse(r.verify())
    def test_idempotent(self):
        s=Scan.objects.create(mode="drill",target="lab",evidence={})
        self.assertEqual(record_scan(s).pk,record_scan(s).pk)
