"""Compare-and-set job transitions; terminal states cannot be reopened."""
from django.db import transaction
from django.db.models.functions import Now
from datetime import timedelta
from uuid import uuid4

LEASE = timedelta(seconds=45)
HEARTBEAT_INTERVAL = 10

QUEUED = "queued"
RUNNING = "running"
COMPLETED = "completed"
FAILED = "failed"
ACTIVE_STATES = (QUEUED, RUNNING)
TRANSITIONS = {QUEUED: frozenset((RUNNING, FAILED)),
               RUNNING: frozenset((COMPLETED, FAILED)),
               COMPLETED: frozenset(), FAILED: frozenset()}

class JobStateConflict(RuntimeError):
    pass

def transition(job_id, expected, target, *, scan=None, error="", token=None):
    from .jobs import Job
    if target not in TRANSITIONS.get(expected, ()):
        raise ValueError("invalid job transition")
    if (target == COMPLETED) != (scan is not None):
        raise ValueError("completion requires a scan")
    if target == FAILED and not error:
        raise ValueError("failure requires an error")
    if target != FAILED and error:
        raise ValueError("unexpected error")
    if target == RUNNING:
        raise ValueError("use claim_job")
    fields = {"status": target, "error": error[:200]}
    if scan is not None:
        fields["scan"] = scan
    qs = Job.objects.filter(pk=job_id, status=expected)
    if expected == RUNNING:
        qs = owned(job_id, token)
        fields.update(owner_token=None, lease_until=None)
    return qs.update(**fields) == 1

def lock_running(job_id, token):
    from .jobs import Job
    if not transaction.get_connection().in_atomic_block:
        raise RuntimeError("job lock requires transaction")
    if not owned(job_id, token).select_for_update().exists():
        raise JobStateConflict("job no longer running")

def claim_job(job_id):
    from .jobs import Job
    token = uuid4()
    if Job.objects.filter(pk=job_id, status=QUEUED).update(
        status=RUNNING, owner_token=token, heartbeat_at=Now(),
        lease_until=Now()+LEASE, error=""):
        return token
    return None

def owned(job_id, token):
    from .jobs import Job
    if token is None:
        raise ValueError("ownership token required")
    return Job.objects.filter(pk=job_id, status=RUNNING, owner_token=token,
                              lease_until__gt=Now())

def renew(job_id, token):
    return owned(job_id, token).update(heartbeat_at=Now(), lease_until=Now()+LEASE) == 1
