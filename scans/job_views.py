from django.contrib.admin.views.decorators import staff_member_required
from django.views.decorators.http import require_POST
from django.shortcuts import redirect
from django.http import HttpResponseBadRequest
from django.db import transaction
from .models import Job,Authorization
from .tasks import execute_job
from .authorization import LAB_MODES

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
        if Job.objects.filter(status__in=["queued","running"]).exists():
            return HttpResponseBadRequest("A job is already active")
        auth=Authorization.objects.select_related("asset").filter(pk=request.POST.get("authorization") if str(request.POST.get("authorization","")).isdigit() else None).first()
        if not auth or not auth.permits(mode):
            return HttpResponseBadRequest("Valid authorization required")
        job=Job.objects.create(mode=mode,authorization=auth,requested_by=request.user,authorization_snapshot=auth.snapshot())
    try:
        if auth.asset.scope=='remote':
            execute_job.apply_async(args=[job.pk],queue='scanner')
        else:
            execute_job.delay(job.pk)
    except Exception:
        Job.objects.filter(pk=job.pk,status="queued").update(status="failed",error="Queue unavailable")
    return redirect("/")
