from datetime import timedelta
from django.test import TestCase
from django.utils import timezone
from django.core.management import call_command, CommandError
from .models import Job
from .job_state import claim_job, renew, quarantine_expired, resolve_orphan, ACTIVE_STATES, transition

class RecoveryTests(TestCase):
    def test_quarantine_fences_and_blocks_launch(self):
        job = Job.objects.create(mode="validation")
        token = claim_job(job.pk)
        Job.objects.filter(pk=job.pk).update(lease_until=timezone.now()-timedelta(seconds=1))
        self.assertEqual(quarantine_expired(), 1)
        self.assertEqual(quarantine_expired(), 0)
        self.assertTrue(Job.objects.filter(pk=job.pk,status__in=ACTIVE_STATES).exists())
        self.assertFalse(renew(job.pk, token))
        self.assertFalse(transition(job.pk,"running","failed",error="late",token=token))
        self.assertIsNone(claim_job(job.pk))
        with self.assertRaises(CommandError):
            call_command("recover_jobs",resolve=job.pk)
        self.assertTrue(resolve_orphan(job.pk))
        self.assertFalse(resolve_orphan(job.pk))
        job.refresh_from_db()
        self.assertEqual(job.status,"failed")

    def test_live_queued_and_terminal_untouched(self):
        live=Job.objects.create(mode="validation")
        claim_job(live.pk)
        Job.objects.create(mode="validation")
        Job.objects.create(mode="validation",status="completed")
        Job.objects.create(mode="validation",status="running")
        call_command("recover_jobs")
        self.assertEqual(Job.objects.filter(status="orphaned").count(),0)
        self.assertEqual(quarantine_expired(),1)
        self.assertEqual(Job.objects.filter(status="running").count(),1)
