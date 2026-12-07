"""Explicit bounded republishing of never-claimed lab jobs; not execution retry."""
from django.db import transaction
from django.db.models import F
from .models import Job
from .tasks import execute_job
from .job_state import QUEUED

MAX_REPUBLISH = 3

def republish_lab(job_id):
    with transaction.atomic():
        job = Job.objects.select_for_update().filter(pk=job_id,status=QUEUED).first()
        if (job is None or job.owner_token is not None or job.heartbeat_at is not None
                or job.deadline_at is not None or job.publish_retries >= MAX_REPUBLISH
                or not job.authorization or job.authorization.asset.scope != "lab"
                or not job.authorization.permits(job.mode)):
            return False
        Job.objects.filter(pk=job_id).update(publish_retries=F("publish_retries")+1)
    try:
        execute_job.delay(job_id)
    except Exception:
        Job.objects.filter(pk=job_id,status=QUEUED).update(error="Queue delivery uncertain; operator retry available")
        return False
    Job.objects.filter(pk=job_id,status=QUEUED).update(error="")
    return True
