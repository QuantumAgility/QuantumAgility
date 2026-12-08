"""Explicit operator-invoked tick; uses existing remote queue and authorization."""
from datetime import timedelta
from django.conf import settings
from django.db import transaction, connection
from django.utils import timezone
from .models import MonitorPlan, MonitorRun, Job
from .job_state import ACTIVE_STATES, transition, QUEUED, FAILED
from .brokers import publish_remote
from netpolicy import load_policy, NetworkPolicyError
from quantumagility.monitoring import monitor
from quantumagility.readiness_policy import evaluate, validate_policy

def collect():
    for pk in MonitorRun.objects.filter(processed=False,job__status__in=("completed","failed")).order_by("pk").values_list("pk",flat=True)[:100]:
        with transaction.atomic():
            run=MonitorRun.objects.select_for_update(of=("self",)).select_related("job__scan").get(pk=pk)
            if run.processed: continue
            job=run.job
            try:
                if job.status!="completed" or not job.scan_id:
                    result={"verdict":"INCONCLUSIVE","events":[{"kind":"scan_failed"}]}
                else:
                    previous=MonitorRun.objects.filter(plan=run.plan,processed=True,job__status="completed",pk__lt=run.pk).select_related("job__scan").order_by("-pk").first()
                    if previous and previous.job.scan_id and previous.job.authorization_snapshot.get("target")==job.authorization_snapshot.get("target"):
                        result=monitor(previous.job.scan.evidence,job.scan.evidence,run.policy)
                    else:
                        decision=evaluate(job.scan.evidence,run.policy)
                        result={"verdict":decision["verdict"],"events":[{"kind":"baseline"}],"decision":decision}
                        if decision["verdict"]!="PASS":
                            result["events"].append({"kind":"policy_not_satisfied","verdict":decision["verdict"]})
            except (ValueError,TypeError,KeyError,AttributeError):
                result={"verdict":"INCONCLUSIVE","events":[{"kind":"evaluation_failed"}]}
            run.result=result
            run.processed=True
            run.save(update_fields=["result","processed"])

def tick():
    collect()
    if not settings.QA_ACTIVE_SCANNER: return "scanner disabled"
    with transaction.atomic():
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_xact_lock(60401)")
        if Job.objects.filter(status__in=ACTIVE_STATES).exists(): return "busy"
        plan=MonitorPlan.objects.select_for_update().filter(enabled=True,next_due__lte=timezone.now()).order_by("next_due","pk").first()
        if not plan: return "nothing due"
        auth=plan.authorization
        try:
            validate_policy(plan.policy)
            policy=load_policy(settings.QA_NETWORK_POLICY)
            allowed=plan.owner.is_active and plan.owner.is_superuser and auth.asset.scope=="remote" and auth.mode in ("tls","ssh") and auth.permits(auth.mode,policy=policy) and plan.interval_hours in (1,24,168)
        except (NetworkPolicyError, ValueError):
            allowed=False
        if not allowed:
            plan.enabled=False
            plan.last_status="Authorization or configuration rejected"
            plan.save(update_fields=["enabled","last_status"])
            return "rejected"
        job=Job.objects.create(mode=auth.mode,authorization=auth,requested_by=plan.owner,authorization_snapshot=auth.snapshot(policy=policy))
        MonitorRun.objects.create(plan=plan,job=job,policy=plan.policy)
        plan.next_due=timezone.now()+timedelta(hours=plan.interval_hours)
        plan.last_status="Job queued"
        plan.save(update_fields=["next_due","last_status"])
    try:
        publish_remote(job.pk)
    except Exception:
        transition(job.pk,QUEUED,FAILED,error="Monitoring queue unavailable")
        return "publication failed"
    return "submitted"
