"""Compare-and-set job transitions; terminal states cannot be reopened."""
from django.db import transaction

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

def transition(job_id, expected, target, *, scan=None, error=""):
    from .jobs import Job
    if target not in TRANSITIONS.get(expected, ()):
        raise ValueError("invalid job transition")
    if (target == COMPLETED) != (scan is not None):
        raise ValueError("completion requires a scan")
    if target == FAILED and not error:
        raise ValueError("failure requires an error")
    if target != FAILED and error:
        raise ValueError("unexpected error")
    fields = {"status": target, "error": error[:200]}
    if scan is not None:
        fields["scan"] = scan
    return Job.objects.filter(pk=job_id, status=expected).update(**fields) == 1

def lock_running(job_id):
    from .jobs import Job
    if not transaction.get_connection().in_atomic_block:
        raise RuntimeError("job lock requires transaction")
    if not Job.objects.select_for_update().filter(pk=job_id, status=RUNNING).exists():
        raise JobStateConflict("job no longer running")
