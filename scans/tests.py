from django.test import TestCase
from django.contrib.auth import get_user_model
from .models import Scan
class AccessTests(TestCase):
    def test_access(self):
        Scan.objects.create(mode="tls",target="localhost",evidence={})
        self.assertEqual(self.client.get("/").status_code,302)
        self.assertEqual(self.client.get("/api/scans/").status_code,403)
        u=get_user_model().objects.create_user(username="staff",is_staff=True)
        self.client.force_login(u)
        self.assertEqual(self.client.get("/").status_code,200)
        self.assertEqual(self.client.get("/api/scans/").status_code,200)
        self.assertEqual(self.client.post("/api/scans/",{}).status_code,405)
