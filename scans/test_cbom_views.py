from django.test import TestCase
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from .models import Scan

class CBOMViewsTests(TestCase):
    def test_access_and_export(self):
        self.assertEqual(self.client.get("/cbom/").status_code,302)
        user=get_user_model().objects.create_user(username="cbom-staff",is_staff=True)
        self.client.force_login(user)
        self.assertEqual(self.client.get("/cbom/").status_code,403)
        user.user_permissions.add(Permission.objects.get(codename="view_scan",content_type__app_label="scans"))
        self.client.force_login(user)
        scan=Scan.objects.create(mode="tls",target="fixture",evidence={"version":"0.2.0","mode":"tls","target":"fixture","timestamp":"2026-01-01T00:00:00Z","result":{"baseline":{"established":True,"negotiated_group":"X25519","evidence":{"output":""}},"verified_hybrid_groups":[],"verified_classical_groups":["X25519"],"certificate":{"trust_verified":False}}})
        self.assertContains(self.client.get("/cbom/"),"X25519")
        r=self.client.get(f"/cbom/{scan.pk}/cyclonedx/")
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.json()["bomFormat"],"CycloneDX")
        self.assertIn("no-store",r["Cache-Control"])
        self.assertEqual(self.client.post(f"/cbom/{scan.pk}/native/").status_code,405)
