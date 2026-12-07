from datetime import timedelta
from unittest.mock import patch
from django.test import TestCase
from django.contrib.auth import get_user_model
from django.utils import timezone
from .models import Job, Asset, Authorization
from .job_retry import republish_lab
from .job_state import claim_job

class RetryTests(TestCase):
    def setUp(self):
        self.user=get_user_model().objects.create_user(username="retry",is_staff=True)
        self.asset=Asset.objects.create(name="lab",scope="lab",enabled=True)
        self.auth=Authorization.objects.create(asset=self.asset,mode="drill",approved_by=self.user,reference="synthetic",valid_until=timezone.now()+timedelta(hours=1))
        self.client.force_login(self.user)

    @patch("scans.job_views.execute_job.delay",side_effect=ConnectionError)
    def test_publish_failure_keeps_lab_queued(self,delay):
        self.assertEqual(self.client.post("/jobs/launch/",{"mode":"drill","authorization":self.auth.pk}).status_code,302)
        self.assertEqual(Job.objects.get().status,"queued")

    @patch("scans.job_retry.execute_job.delay")
    def test_bounded_republish_and_claim(self,delay):
        job=Job.objects.create(mode="drill",authorization=self.auth)
        for _ in range(3):
            self.assertTrue(republish_lab(job.pk))
        self.assertFalse(republish_lab(job.pk))
        self.assertEqual(delay.call_count,3)
        self.assertIsNotNone(claim_job(job.pk))
        self.assertIsNone(claim_job(job.pk))
        self.assertFalse(republish_lab(job.pk))

    @patch("scans.job_retry.execute_job.delay",side_effect=ConnectionError)
    def test_uncertain_publish_consumes_attempt(self,delay):
        job=Job.objects.create(mode="drill",authorization=self.auth)
        self.assertFalse(republish_lab(job.pk))
        job.refresh_from_db()
        self.assertEqual((job.status,job.publish_retries),("queued",1))

    @patch("scans.job_retry.execute_job.delay")
    def test_revoked_and_remote_rejected(self,delay):
        job=Job.objects.create(mode="drill",authorization=self.auth)
        self.auth.revoked=True
        self.auth.save()
        self.assertFalse(republish_lab(job.pk))
        self.auth.revoked=False
        self.auth.save()
        self.asset.scope="remote"
        self.asset.save()
        self.assertFalse(republish_lab(job.pk))
        delay.assert_not_called()
