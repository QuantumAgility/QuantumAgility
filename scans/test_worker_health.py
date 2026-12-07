from datetime import timedelta
from unittest.mock import patch
from django.test import TestCase
from django.utils import timezone
from .worker_health import WorkerHealth, snapshot, tick
from .models import Job

class HealthTests(TestCase):
    def test_unknown_and_stale(self):
        self.assertIsNone(snapshot()["lab"])
        WorkerHealth.objects.create(role="lab",checked_at=timezone.now()-timedelta(seconds=61),broker_ok=True)
        self.assertFalse(snapshot()["lab"]["fresh"])

    @patch("redis.Redis.from_url")
    def test_tick_and_quarantine(self, factory):
        factory.return_value.ping.return_value=True
        Job.objects.create(mode="validation",status="running")
        tick("lab")
        data=snapshot()
        self.assertTrue(data["lab"]["fresh"])
        self.assertTrue(data["lab"]["broker_ok"])
        self.assertEqual(data["orphaned"],1)
        factory.return_value.ping.side_effect=ConnectionError
        tick("lab")
        self.assertFalse(snapshot()["lab"]["broker_ok"])
