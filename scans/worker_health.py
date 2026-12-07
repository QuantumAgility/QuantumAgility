"""Local operational signals, without Celery remote control or event channels."""
import logging
from datetime import timedelta
from django.db import models, connections
from django.db.models.functions import Now
from .job_state import expired_jobs, quarantine_expired
from .jobs import Job

logger = logging.getLogger(__name__)
INTERVAL = 15
STALE = timedelta(seconds=60)

class WorkerHealth(models.Model):
    role = models.CharField(max_length=16, primary_key=True)
    checked_at = models.DateTimeField()
    broker_ok = models.BooleanField(default=False)

def snapshot():
    rows = {r["role"]: r for r in WorkerHealth.objects.annotate(
        fresh=models.Case(models.When(checked_at__gt=Now()-STALE, then=True),
                          default=False, output_field=models.BooleanField())
    ).values("role","fresh","broker_ok","checked_at")}
    return {"lab": rows.get("lab"), "scanner": rows.get("scanner"),
            "expired": expired_jobs().count(),
            "orphaned": Job.objects.filter(status="orphaned").count(),
            "queued": Job.objects.filter(status="queued").count()}

def tick(role):
    from django.conf import settings
    from redis import Redis
    if role not in ("lab","scanner"):
        raise ValueError("invalid worker role")
    ok = False
    client = None
    try:
        client = Redis.from_url(settings.CELERY_BROKER_URL,
                                socket_connect_timeout=2, socket_timeout=2,
                                retry_on_timeout=False)
        ok = client.ping() is True
    except Exception:
        logger.warning("worker broker health check failed (%s)", role)
    finally:
        if client is not None:
            client.close()
    WorkerHealth.objects.update_or_create(role=role, defaults={"checked_at":Now(),"broker_ok":ok})
    quarantine_expired()
