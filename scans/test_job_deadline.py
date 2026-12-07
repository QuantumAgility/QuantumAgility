from datetime import timedelta
from django.test import TestCase
from django.utils import timezone
from .models import Job
from .job_state import claim_job, renew, transition, quarantine_expired

class DeadlineTests(TestCase):
    def test_renewal_capped_by_deadline(self):
        job=Job.objects.create(mode="validation")
        token=claim_job(job.pk)
        deadline=timezone.now()+timedelta(seconds=20)
        Job.objects.filter(pk=job.pk).update(deadline_at=deadline)
        self.assertTrue(renew(job.pk,token))
        job.refresh_from_db()
        self.assertEqual(job.lease_until,deadline)
        self.assertEqual(job.deadline_at,deadline)

    def test_expired_deadline_fences_even_live_lease(self):
        job=Job.objects.create(mode="validation")
        token=claim_job(job.pk)
        Job.objects.filter(pk=job.pk).update(deadline_at=timezone.now()-timedelta(seconds=1))
        self.assertFalse(renew(job.pk,token))
        self.assertFalse(transition(job.pk,"running","failed",error="late",token=token))
        self.assertEqual(quarantine_expired(),1)
        job.refresh_from_db()
        self.assertEqual(job.status,"orphaned")
