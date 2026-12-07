import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier
from django.db import connection, connections, transaction, OperationalError
from django.test import TransactionTestCase
from django.utils import timezone
from .models import Job, Scan
from .job_state import claim_job, lock_running, transition, quarantine_expired, JobStateConflict

class RecoveryRaceTests(TransactionTestCase):
    def test_completion_and_recovery(self):
        for expired in (False, True):
            for _ in range(5):
                job=Job.objects.create(mode="validation")
                token=claim_job(job.pk)
                if expired:
                    Job.objects.filter(pk=job.pk).update(lease_until=timezone.now()-timedelta(seconds=1))
                barrier=Barrier(2)
                def complete():
                    try:
                        barrier.wait(timeout=5)
                        with transaction.atomic():
                            lock_running(job.pk,token)
                            scan=Scan.objects.create(mode="validation",target="lab",evidence={})
                            if not transition(job.pk,"running","completed",scan=scan,token=token):
                                raise JobStateConflict()
                        return True
                    except JobStateConflict:
                        return False
                    finally:
                        connections.close_all()
                def recover():
                    try:
                        barrier.wait(timeout=5)
                        return quarantine_expired()
                    finally:
                        connections.close_all()
                with ThreadPoolExecutor(2) as pool:
                    a=pool.submit(complete)
                    b=pool.submit(recover)
                    self.assertEqual(a.result(timeout=20),not expired)
                    self.assertEqual(b.result(timeout=20),int(expired))
                job.refresh_from_db()
                self.assertEqual(job.status,"orphaned" if expired else "completed")
                self.assertEqual(job.scan_id is None,expired)
        self.assertEqual(Scan.objects.count(),5)

    def test_real_lock_timeout(self):
        job=Job.objects.create(mode="validation")
        def blocked():
            try:
                start=time.monotonic()
                with self.assertRaises(OperationalError) as error:
                    Job.objects.filter(pk=job.pk).update(error="blocked")
                self.assertEqual(error.exception.__cause__.sqlstate,"55P03")
                return time.monotonic()-start
            finally:
                connections.close_all()
        with ThreadPoolExecutor(1) as pool:
            with transaction.atomic():
                Job.objects.select_for_update().get(pk=job.pk)
                elapsed=pool.submit(blocked).result(timeout=12)
                self.assertGreaterEqual(elapsed,4.8)
                self.assertLess(elapsed,10)
        job.refresh_from_db()
        self.assertEqual(job.error,"")

    def test_real_statement_timeout(self):
        start=time.monotonic()
        with self.assertRaises(OperationalError) as error:
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_sleep(30)")
        self.assertEqual(error.exception.__cause__.sqlstate,"57014")
        elapsed=time.monotonic()-start
        self.assertGreaterEqual(elapsed,14.8)
        self.assertLess(elapsed,22)
