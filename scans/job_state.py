"""Compare-and-set job transitions; terminal states cannot be reopened."""
from django.db import transaction
from django.db.models.functions import Now, Least
from datetime import timedelta
from uuid import uuid4

LEASE = timedelta(seconds=45)
HEARTBEAT_INTERVAL = 10
JOB_BUDGET = timedelta(seconds=180)

QUEUED = "queued"
RUNNING = "running"
COMPLETED = "completed"
FAILED = "failed"
ORPHANED = "orphaned"
ACTIVE_STATES = (QUEUED, RUNNING, ORPHANED)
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
    with transaction.atomic():
        if not Job.objects.select_for_update().filter(pk=job_id).exists():
            return False
        return qs.update(**fields) == 1

def lock_running(job_id, token):
    from .jobs import Job
    if not transaction.get_connection().in_atomic_block:
        raise RuntimeError("job lock requires transaction")
    if not Job.objects.select_for_update().filter(pk=job_id).exists() or not owned(job_id, token).exists():
        raise JobStateConflict("job no longer running")

def claim_job(job_id):
    from .jobs import Job
    token = uuid4()
    if Job.objects.filter(pk=job_id, status=QUEUED).update(
        status=RUNNING, owner_token=token, heartbeat_at=Now(),
        lease_until=Now()+LEASE, deadline_at=Now()+JOB_BUDGET, error=""):
        return token
    return None

def owned(job_id, token):
    from .jobs import Job
    if token is None:
        raise ValueError("ownership token required")
    return Job.objects.filter(pk=job_id, status=RUNNING, owner_token=token,
                              lease_until__gt=Now(), deadline_at__gt=Now())

def renew(job_id, token):
    from .jobs import Job
    with transaction.atomic():
        if not Job.objects.select_for_update().filter(pk=job_id).exists():
            return False
        return owned(job_id, token).update(heartbeat_at=Now(), lease_until=Least(Now()+LEASE, "deadline_at")) == 1

def expired_jobs():
    from .jobs import Job
    from django.db.models import Q
    return Job.objects.filter(status=RUNNING).filter(
        Q(lease_until__lte=Now()) | Q(lease_until__isnull=True) |
        Q(owner_token__isnull=True) | Q(deadline_at__lte=Now()) | Q(deadline_at__isnull=True))

def quarantine_expired():
    # Keep the global launch gate closed until an operator confirms execution stopped.
    return expired_jobs().update(status=ORPHANED, owner_token=None,
                                 lease_until=None, error="Worker lease or execution deadline expired")

def resolve_orphan(job_id):
    from .jobs import Job
    return Job.objects.filter(pk=job_id, status=ORPHANED).update(
        status=FAILED, error="Orphan resolved: operator confirmed execution stopped") == 1

def cancel_job(job_id):
    from .jobs import Job
    with transaction.atomic():
        job = Job.objects.select_for_update().filter(pk=job_id).first()
        if job is None:
            return False
        if job.status == QUEUED:
            Job.objects.filter(pk=job_id).update(status="cancelled", error="Cancelled before execution")
        elif job.status == RUNNING:
            Job.objects.filter(pk=job_id).update(status=ORPHANED, owner_token=None,
                lease_until=None, error="Cancellation requested; confirm execution stopped")
        else:
            return False
        return True

def quarantine_owned(job_id, token, error):
    """Fence uncertain execution without reopening the global launch gate."""
    if token is None:
        return False
    from .jobs import Job
    with transaction.atomic():
        if not Job.objects.select_for_update().filter(pk=job_id).exists():
            return False
        return Job.objects.filter(pk=job_id, status=RUNNING, owner_token=token).update(
            status=ORPHANED, owner_token=None, lease_until=None, error=error[:200]) == 1
