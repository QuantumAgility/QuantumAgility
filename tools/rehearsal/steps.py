"""Migration ve rollback provası adımları (DEVELOPMENT/CI ONLY; runtime image'a girmez).

Hem v0.18.0 hem v0.18.1 kodu içinde, /app çalışma dizininde çalışır:
    python /rehearsal/steps.py <adım>
Her adım sonunda veritabanı özetini tek satır JSON olarak "SUMMARY " önekiyle yazdırır.
"""
import json
import os
import subprocess
import sys
import tempfile
from datetime import timedelta

sys.path.insert(0, "/app")
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "quantumweb.settings")
import django  # noqa: E402

django.setup()

from django.contrib.auth import get_user_model  # noqa: E402
from django.db import connection  # noqa: E402
from django.utils import timezone  # noqa: E402
from scans.audit import record_scan  # noqa: E402
from scans.models import Asset, Authorization, EvidenceRecord, Job, Scan  # noqa: E402


def columns():
    with connection.cursor() as cursor:
        return sorted(c.name for c in connection.introspection.get_table_description(cursor, "scans_authorization"))


def summary():
    auths = []
    for a in Authorization.objects.select_related("asset").order_by("pk"):
        row = {"pk": a.pk, "asset": a.asset.name, "mode": a.mode, "permits": a.permits(a.mode),
               "snapshot_keys": sorted((a.target_snapshot or {}).keys())}
        for field in ("requires_reauthorization", "reauthorization_reason", "private_network_target_sha256"):
            if hasattr(a, field):
                row[field] = getattr(a, field)
        auths.append(row)
    return {
        "counts": {m.__name__: m.objects.count() for m in (Asset, Authorization, Job, Scan, EvidenceRecord)},
        "evidence": [{"pk": r.pk, "sha256": r.sha256, "verify": r.verify()} for r in EvidenceRecord.objects.order_by("pk")],
        "jobs": [{"pk": j.pk, "mode": j.mode, "status": j.status, "error": j.error} for j in Job.objects.order_by("pk")],
        "authorizations": auths,
        "authorization_columns": columns(),
    }


def ssh_key():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{tmp}/k"], check=True)
        return open(f"{tmp}/k.pub").read().strip()


def admin():
    return get_user_model().objects.get(username="rehearsal")


def run_lab_job(auth):
    from scans.tasks import execute_job
    job = Job.objects.create(mode=auth.mode, authorization=auth, requested_by=admin(), authorization_snapshot=auth.snapshot())
    execute_job(job.pk)
    job.refresh_from_db()
    return job


def old_seed():
    """v0.18.0 kodu: örnek asset, authorization, job ve evidence kayıtları."""
    from scans.targets import target_config
    user = get_user_model().objects.create_superuser("rehearsal", "rehearsal@example.invalid", "unused-password")
    later = timezone.now() + timedelta(days=2)
    lab = Asset.objects.create(name="lab", scope="lab", enabled=True)
    lab_auth = Authorization.objects.create(asset=lab, mode="validation", approved_by=user, reference="rehearsal", valid_until=later)
    tls = Asset.objects.create(name="tls", scope="remote", enabled=True, target_ip="9.9.9.9", protocol="tls", port=443, server_name="Fixture.Example")
    Authorization.objects.create(asset=tls, mode="tls", approved_by=user, reference="rehearsal", valid_until=later, target_snapshot=target_config(tls))
    ssh = Asset.objects.create(name="ssh", scope="remote", enabled=True, target_ip="9.9.9.10", protocol="ssh", port=22, ssh_host_key=" ".join(ssh_key().split()[:2]))  # 0.18.0 yorum alanını kabul etmez
    Authorization.objects.create(asset=ssh, mode="ssh", approved_by=user, reference="rehearsal", valid_until=later, target_snapshot=target_config(ssh))
    # Gerçek lab çalıştırması (eski kod yolu) ve evidence kaydı
    job = run_lab_job(lab_auth)
    assert job.status == "completed", job.error
    # Remote tarama yerine sentetik bir evidence kaydı (ağa çıkılmaz)
    scan = Scan.objects.create(mode="tls", target="9.9.9.9:443", evidence={"version": "0.2.0", "synthetic": True}, assessment={})
    record_scan(scan, asset=tls, authorization_snapshot={"synthetic": True, "target": Authorization.objects.get(mode="tls").target_snapshot})


def new_after_migrate():
    """v0.18.1 kodu: review, gerçek lab çalıştırması ve rollback'te kaybolacak private onay verisi."""
    from io import StringIO
    from django.core.management import call_command
    from scans.targets import target_config
    out = StringIO()
    call_command("review_authorizations", stdout=out)
    print("REVIEW " + json.dumps(out.getvalue().splitlines()))
    lab_auth = Authorization.objects.get(mode="validation")
    job = run_lab_job(lab_auth)
    assert job.status == "completed", job.error
    later = timezone.now() + timedelta(days=1)
    private = Asset.objects.create(name="private", scope="remote", enabled=True, target_ip="10.20.1.10", protocol="tls", port=443)
    auth = Authorization.objects.create(asset=private, mode="tls", approved_by=admin(), reference="rehearsal", valid_until=later, target_snapshot=target_config(private))
    auth.approve_private(admin(), "rehearsal approval", later - timedelta(hours=1))


def old_after_rollback():
    """v0.18.0 kodu, şema geri alındıktan sonra: yeni authorization oluşturma ve lab çalıştırma."""
    lab = Asset.objects.get(name="lab")
    auth = Authorization.objects.create(asset=lab, mode="validation", approved_by=admin(), reference="after rollback",
                                        valid_until=timezone.now() + timedelta(days=1))
    job = run_lab_job(auth)
    assert job.status == "completed", job.error


STEPS = {"old_seed": old_seed, "new_after_migrate": new_after_migrate, "old_after_rollback": old_after_rollback, "summary": lambda: None}

if __name__ == "__main__":
    STEPS[sys.argv[1]]()
    print("SUMMARY " + json.dumps(summary(), sort_keys=True))
