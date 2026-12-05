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
    def test_csrf(self):
        c=Client(enforce_csrf_checks=True); c.force_login(self.staff)
        self.assertEqual(c.post("/jobs/launch/",{"mode":"drill"}).status_code,403)
