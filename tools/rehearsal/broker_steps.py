"""Broker yükseltme/geri alma provası adımları (DEVELOPMENT/CI ONLY; runtime image'a girmez).

v0.18.1 ve v0.18.2 image'larında /app içinde çalışır:  python /rehearsal/broker_steps.py <adım> [arg]
Yalnızca sentetik veri üretir. Her adım "SUMMARY " önekiyle tek satır JSON yazar.
"""
import json
import os
import sys
import time
from datetime import timedelta

sys.path.insert(0, "/app")
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "quantumweb.settings")
import django  # noqa: E402

django.setup()

from django.conf import settings  # noqa: E402
from django.contrib.auth import get_user_model  # noqa: E402
from django.db import connection  # noqa: E402
from django.utils import timezone  # noqa: E402
from scans.audit import record_scan  # noqa: E402
from scans.models import Asset, Authorization, EvidenceRecord, Job, Scan  # noqa: E402

TERMINAL = ("completed", "failed")


def summary():
    with connection.cursor() as c:
        c.execute("SELECT app, name FROM django_migrations WHERE app='scans' ORDER BY id DESC LIMIT 1")
        head = c.fetchone()
    return {
        "counts": {m.__name__: m.objects.count() for m in (Asset, Authorization, Job, Scan, EvidenceRecord)},
        "evidence": [{"pk": r.pk, "sha256": r.sha256, "verify": r.verify()} for r in EvidenceRecord.objects.order_by("pk")],
        "jobs": [{"pk": j.pk, "mode": j.mode, "status": j.status, "error": j.error} for j in Job.objects.order_by("pk")],
        "remote_permits": {a.asset.name: a.permits(a.mode) for a in Authorization.objects.select_related("asset")
                           if a.asset.scope == "remote"},
        "migration_head": list(head) if head else None,
        "active_scanner": bool(getattr(settings, "QA_ACTIVE_SCANNER", False)),
    }


def admin():
    return get_user_model().objects.get(username="rehearsal")


def lab_auth():
    return Authorization.objects.select_related("asset").get(asset__name="lab", mode="validation")


def wait(job_ids, timeout=240):
    end = time.time() + timeout
    while time.time() < end:
        if not Job.objects.filter(pk__in=job_ids).exclude(status__in=TERMINAL).exists():
            return True
        time.sleep(1)
    return False


def publish(job):
    from scans.tasks import execute_job
    execute_job.delay(job.pk)


def new_lab_job():
    auth = lab_auth()
    return Job.objects.create(mode=auth.mode, authorization=auth, requested_by=admin(), authorization_snapshot=auth.snapshot())


def seed():
    """Sentetik asset/authorization, gerçek worker üzerinden lab işi ve sentetik remote evidence."""
    from scans.targets import target_config
    user = get_user_model().objects.create_superuser("rehearsal", "rehearsal@example.invalid", "unused-password")
    later = timezone.now() + timedelta(days=2)
    lab = Asset.objects.create(name="lab", scope="lab", enabled=True)
    Authorization.objects.create(asset=lab, mode="validation", approved_by=user, reference="rehearsal", valid_until=later)
    tls = Asset.objects.create(name="tls", scope="remote", enabled=True, target_ip="9.9.9.9", protocol="tls", port=443)
    remote = Authorization.objects.create(asset=tls, mode="tls", approved_by=user, reference="rehearsal", valid_until=later,
                                          target_snapshot=target_config(tls))
    scan = Scan.objects.create(mode="tls", target="9.9.9.9:443", evidence={"version": "0.2.0", "synthetic": True}, assessment={})
    record_scan(scan, asset=tls, authorization_snapshot={"synthetic": True, "target": remote.target_snapshot})
    job = new_lab_job()
    publish(job)
    assert wait([job.pk]), "lab job did not finish via the worker"
    job.refresh_from_db()
    assert job.status == "completed", job.error


def lab_job():
    """Yeni bir lab işini gerçek broker'a yayınlar ve worker'ın tamamlamasını bekler."""
    job = new_lab_job()
    publish(job)
    ok = wait([job.pk])
    job.refresh_from_db()
    print("LABJOB " + json.dumps({"pk": job.pk, "finished": ok, "status": job.status, "error": job.error}))
    assert job.status == "completed", (job.status, job.error)


def enqueue_only():
    """Worker çalışmıyorken kuyrukta bekleyen bir lab işi bırakır."""
    job = new_lab_job()
    publish(job)
    print("ENQUEUED " + json.dumps({"pk": job.pk}))


def take_unacked():
    """Bir mesajı ack etmeden alır ve süreci öldürür: çökmüş worker'ın bıraktığı unacked teslimat."""
    from kombu import Connection
    conn = Connection(settings.CELERY_BROKER_URL)
    q = conn.SimpleQueue("celery")
    msg = q.get(block=True, timeout=10)
    print("TAKEN " + json.dumps({"task_id": msg.headers.get("id")}), flush=True)
    os._exit(9)


def restore_unacked():
    """Drain adımı (worker durmuşken): unacked teslimatları görünürlük süresini beklemeden kuyruğa geri koyar.
    Atomik claim sayesinde zaten işlenmiş bir job yeniden çalışmaz."""
    from kombu import Connection
    with Connection(settings.CELERY_BROKER_URL, transport_options={"visibility_timeout": 0}) as conn:
        ch = conn.default_channel
        before = len(ch.client.zrange(ch.unacked_index_key, 0, -1))
        ch.qos.restore_visible(start=0, num=10000)
        after = len(ch.client.zrange(ch.unacked_index_key, 0, -1))
    print("RESTORED " + json.dumps({"before": before, "after": after}))


def fail_running():
    """Claim edilmiş ama tamamlanmamış (çökmüş) işler: kendiliğinden yeniden çalıştırılmaz, açıkça kapatılır."""
    n = Job.objects.filter(status="running").update(status="failed", error="Interrupted before broker change")
    print("FAILED_RUNNING " + json.dumps({"count": n}))


def mark_running():
    """Sentetik çökme: bir lab işini running durumunda bırakır (claim sonrası worker kaybı)."""
    job = new_lab_job()
    Job.objects.filter(pk=job.pk).update(status="running")
    print("RUNNING " + json.dumps({"pk": job.pk}))


def remote_publish():
    """v0.18.2: yetkisiz sentetik bir remote job'u scanner broker'ına yayınlar (yalnızca izole prova)."""
    from scans.brokers import publish_remote
    job = Job.objects.create(mode="tls")
    publish_remote(job.pk)
    ok = wait([job.pk], timeout=60)
    job.refresh_from_db()
    print("REMOTE " + json.dumps({"pk": job.pk, "finished": ok, "status": job.status, "error": job.error}))


STEPS = {"seed": seed, "lab_job": lab_job, "enqueue_only": enqueue_only, "take_unacked": take_unacked,
         "restore_unacked": restore_unacked, "fail_running": fail_running, "mark_running": mark_running,
         "remote_publish": remote_publish, "summary": lambda: None}

if __name__ == "__main__":
    STEPS[sys.argv[1]]()
    print("SUMMARY " + json.dumps(summary(), sort_keys=True))
