from django.test import TestCase
from .models import Job
from .job_state import cancel_job, claim_job, renew, ACTIVE_STATES

class CancelTests(TestCase):
    def test_queued_cancel(self):
        job=Job.objects.create(mode="validation")
        self.assertTrue(cancel_job(job.pk))
        self.assertIsNone(claim_job(job.pk))
        self.assertFalse(cancel_job(job.pk))
        job.refresh_from_db()
        self.assertEqual(job.status,"cancelled")

    def test_running_cancel_quarantines(self):
        job=Job.objects.create(mode="validation")
        token=claim_job(job.pk)
        self.assertTrue(cancel_job(job.pk))
        self.assertFalse(renew(job.pk,token))
        job.refresh_from_db()
        self.assertEqual(job.status,"orphaned")
        self.assertIn(job.status,ACTIVE_STATES)
