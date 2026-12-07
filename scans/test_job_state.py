from django.test import TestCase
from .models import Job, Scan
from .job_state import transition, lock_running, JobStateConflict, claim_job, renew

class JobStateTests(TestCase):
    def test_terminal_state_immutable(self):
        job = Job.objects.create(mode="validation")
        token = claim_job(job.pk)
        self.assertIsNotNone(token)
        self.assertIsNone(claim_job(job.pk))
        self.assertTrue(transition(job.pk, "running", "failed", error="test", token=token))
        self.assertFalse(transition(job.pk, "running", "failed", error="late", token=token))
        with self.assertRaises(ValueError):
            transition(job.pk, "failed", "running")
        with self.assertRaises(JobStateConflict):
            lock_running(job.pk, token)
        job.refresh_from_db()
        self.assertEqual(job.error, "test")

    def test_completion(self):
        job = Job.objects.create(mode="validation")
        token = claim_job(job.pk)
        lock_running(job.pk, token)
        scan = Scan.objects.create(mode="validation", target="lab", evidence={})
        self.assertTrue(transition(job.pk, "running", "completed", scan=scan, token=token))
        self.assertFalse(transition(job.pk, "running", "failed", error="late", token=token))
        job.refresh_from_db()
        self.assertEqual(job.scan_id, scan.pk)
        self.assertEqual(job.status, "completed")

    def test_invalid_transition(self):
        job = Job.objects.create(mode="validation")
        with self.assertRaises(ValueError):
            transition(job.pk, "queued", "completed")
        with self.assertRaises(ValueError):
            transition(job.pk, "queued", "failed")

    def test_expired_or_wrong_token_cannot_renew_or_finish(self):
        from datetime import timedelta
        from django.utils import timezone
        from uuid import uuid4
        job = Job.objects.create(mode="validation")
        token = claim_job(job.pk)
        self.assertTrue(renew(job.pk, token))
        self.assertFalse(renew(job.pk, uuid4()))
        Job.objects.filter(pk=job.pk).update(lease_until=timezone.now()-timedelta(seconds=1))
        self.assertFalse(renew(job.pk, token))
        self.assertFalse(transition(job.pk, "running", "failed", error="late", token=token))
        with self.assertRaises(JobStateConflict):
            lock_running(job.pk, token)

    def test_missing_owner_cannot_quarantine(self):
        from .job_state import quarantine_owned
        job = Job.objects.create(mode="validation", status="running")
        self.assertFalse(quarantine_owned(job.pk, None, "missing owner"))
        job.refresh_from_db()
        self.assertEqual(job.status, "running")
