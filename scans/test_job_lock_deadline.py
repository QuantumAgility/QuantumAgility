import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Event
from django.db import connections, transaction
from django.test import TransactionTestCase
from django.utils import timezone
from .models import Job
from .job_state import claim_job, renew, quarantine_expired

class LockDeadlineTests(TransactionTestCase):
    def test_waiting_renewal_cannot_revive_expired_lease(self):
        job=Job.objects.create(mode="validation")
        token=claim_job(job.pk)
        Job.objects.filter(pk=job.pk).update(lease_until=timezone.now()+timedelta(seconds=2))
        started=Event()
        def attempt():
            try:
                started.set()
                return renew(job.pk,token)
            finally:
                connections.close_all()
        with ThreadPoolExecutor(1) as pool:
            with transaction.atomic():
                Job.objects.select_for_update().get(pk=job.pk)
                future=pool.submit(attempt)
                self.assertTrue(started.wait(2))
                time.sleep(3)
            self.assertFalse(future.result(timeout=10))
        self.assertEqual(quarantine_expired(),1)
