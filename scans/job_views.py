from django.contrib.admin.views.decorators import staff_member_required
from django.views.decorators.http import require_POST
from django.shortcuts import redirect
from django.http import HttpResponseBadRequest
from django.db import transaction
from .models import Job,Authorization
from .job_state import ACTIVE_STATES, transition, QUEUED, FAILED
from .tasks import execute_job
from .brokers import publish_remote
from .authorization import LAB_MODES
from django.conf import settings
from netpolicy import NetworkPolicyError, load_policy

@staff_member_required
@require_POST
def launch(request):
    mode=request.POST.get("mode")
    if mode not in ("tls","ssh",*LAB_MODES):
        return HttpResponseBadRequest("Invalid mode")
    with transaction.atomic():
        from django.db import connection
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_xact_lock(60401)")
        if Job.objects.filter(status__in=ACTIVE_STATES).exists():
            return HttpResponseBadRequest("A job is already active")
        auth=Authorization.objects.select_related("asset").filter(pk=request.POST.get("authorization") if str(request.POST.get("authorization","")).isdigit() else None).first()
        policy=None
        if auth and auth.asset.scope=='remote':
            # Yetki kontrolü ve job snapshot'ı aynı politika nesnesiyle yapılır; özet job'a kaydedilir
            try:
                policy=load_policy(settings.QA_NETWORK_POLICY)
            except NetworkPolicyError:
                return HttpResponseBadRequest("Network policy unavailable")
        if not auth or not auth.permits(mode,policy=policy):
            return HttpResponseBadRequest("Valid authorization required")
        job=Job.objects.create(mode=mode,authorization=auth,requested_by=request.user,authorization_snapshot=auth.snapshot(policy=policy))
    try:
        if auth.asset.scope=='remote':
            # Remote işler ayrı broker'a (redis-scanner) ve yalnızca scanner kuyruğuna gider
            publish_remote(job.pk)
        else:
            execute_job.delay(job.pk)
    except Exception:
        if auth.asset.scope == "remote":
            transition(job.pk, QUEUED, FAILED, error="Queue unavailable")
        else:
            Job.objects.filter(pk=job.pk,status=QUEUED).update(error="Queue delivery uncertain; operator retry available")
    return redirect("/")

@staff_member_required
@require_POST
def cancel(request, job_id):
    from .job_state import cancel_job
    from .security_events import record_event
    if not request.user.is_superuser or not request.user.is_verified():
        from django.http import HttpResponseForbidden
        return HttpResponseForbidden("Verified administrator required")
    with transaction.atomic():
        if not cancel_job(job_id):
            return HttpResponseBadRequest("Job cannot be cancelled")
        record_event("job_cancel_requested", request, request.user, target=str(job_id))
    return redirect("/")
