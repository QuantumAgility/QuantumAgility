from datetime import timedelta
from unittest.mock import patch
from django.test import TestCase
from django.contrib.auth import get_user_model
from django.utils import timezone
from .models import Asset,Authorization,Job
from .tasks import execute_job

class AuthorizationTests(TestCase):
    def setUp(self):
        self.user=get_user_model().objects.create_user(username="operator",is_staff=True)
        self.asset=Asset.objects.create(name="test lab",scope="lab",enabled=True)
        self.auth=Authorization.objects.create(asset=self.asset,mode="drill",approved_by=self.user,reference="synthetic test",valid_until=timezone.now()+timedelta(hours=1))
        self.client.force_login(self.user)
    def test_scope(self):
        self.assertTrue(self.auth.permits("drill"))
        self.assertFalse(self.auth.permits("tls"))
    def test_expiry_and_revocation(self):
        self.auth.valid_until=timezone.now()-timedelta(seconds=1)
        self.assertFalse(self.auth.permits("drill"))
        self.auth.valid_until=timezone.now()+timedelta(hours=1)
        self.auth.revoked=True
        self.assertFalse(self.auth.permits("drill"))
    def test_missing_authorization(self):
        self.assertEqual(self.client.post("/jobs/launch/",{"mode":"drill"}).status_code,400)
    @patch("scans.job_views.execute_job.delay")
    def test_authorized_launch(self,delay):
        self.assertEqual(self.client.post("/jobs/launch/",{"mode":"drill","authorization":self.auth.pk}).status_code,302)
        job=Job.objects.get()
        self.assertEqual(job.requested_by,self.user)
        delay.assert_called_once_with(job.pk)
    @patch("scans.tasks.subprocess.run")
    def test_worker_rechecks_revocation(self,run):
        job=Job.objects.create(mode="drill",authorization=self.auth,requested_by=self.user)
        self.auth.revoked=True
        self.auth.save()
        execute_job(job.pk)
        job.refresh_from_db()
        self.assertEqual(job.status,"failed")
        run.assert_not_called()
