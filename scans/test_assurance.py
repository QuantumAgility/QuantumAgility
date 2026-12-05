from django.test import TestCase,Client
from django.contrib.auth import get_user_model
from unittest.mock import patch
class AssuranceTests(TestCase):
    def setUp(self):
        self.staff=get_user_model().objects.create_user(username="assurance-staff",is_staff=True)
        self.user=get_user_model().objects.create_user(username="assurance-user")
    def test_access(self):
        self.assertEqual(self.client.get("/assurance/evidence/").status_code,302)
        self.client.force_login(self.user)
        self.assertEqual(self.client.get("/assurance/evidence/").status_code,302)
    def test_allowlist(self):
        self.client.force_login(self.staff)
        self.assertEqual(self.client.get("/assurance/secrets/").status_code,404)
        self.assertEqual(self.client.post("/assurance/evidence/").status_code,405)
    @patch("scans.assurance_views.read",return_value=b'{"counts":{"PASS":9}}')
    def test_report(self,read):
        self.client.force_login(self.staff)
        self.assertContains(self.client.get("/assurance/validation/"),"PASS")
    @patch("scans.assurance_views.pq_verify",return_value={"policy":"dual-v1"})
    @patch("scans.assurance_views.verify",return_value={"legacy":True})
    def test_evidence_verifier_policy_contract(self,legacy,dual):
        # Dashboard legacy formatı açıkça onaylamalı ve v0.14 için yalnızca dual-v1 kabul etmeli
        self.client.force_login(self.staff)
        response=self.client.get("/assurance/evidence/")
        self.assertEqual(response.status_code,200)
        self.assertIsNone(response.context["error"])
        self.assertIs(legacy.call_args.kwargs["allow_legacy"],True)
        self.assertEqual(dual.call_args.kwargs["accepted_policies"],frozenset({"dual-v1"}))
        self.assertNotIn("allow_test_keys",legacy.call_args.kwargs)
        self.assertNotIn("allow_test_keys",dual.call_args.kwargs)
    def test_csrf(self):
        c=Client(enforce_csrf_checks=True); c.force_login(self.staff)
        self.assertEqual(c.post("/jobs/launch/",{"mode":"drill"}).status_code,403)
