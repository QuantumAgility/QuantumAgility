from django.test import TestCase
from .models import Job, Scan
from .job_state import transition, lock_running, JobStateConflict

class JobStateTests(TestCase):
    def test_terminal_state_immutable(self):
        job = Job.objects.create(mode="validation")
        self.assertTrue(transition(job.pk, "queued", "running"))
        self.assertFalse(transition(job.pk, "queued", "running"))
        self.assertTrue(transition(job.pk, "running", "failed", error="test"))
        self.assertFalse(transition(job.pk, "running", "failed", error="late"))
        with self.assertRaises(ValueError):
            transition(job.pk, "failed", "running")
        with self.assertRaises(JobStateConflict):
            lock_running(job.pk)
        job.refresh_from_db()
        self.assertEqual(job.error, "test")

    def test_completion(self):
        job = Job.objects.create(mode="validation")
        transition(job.pk, "queued", "running")
        lock_running(job.pk)
        scan = Scan.objects.create(mode="validation", target="lab", evidence={})
        self.assertTrue(transition(job.pk, "running", "completed", scan=scan))
        self.assertFalse(transition(job.pk, "running", "failed", error="late"))
        job.refresh_from_db()
        self.assertEqual(job.scan_id, scan.pk)
        self.assertEqual(job.status, "completed")

    def test_invalid_transition(self):
        job = Job.objects.create(mode="validation")
        with self.assertRaises(ValueError):
            transition(job.pk, "queued", "completed")
        with self.assertRaises(ValueError):
            transition(job.pk, "queued", "failed")
