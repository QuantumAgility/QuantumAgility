"""0.18.1 öncesi remote authorization snapshot'larını işaretler.

Kurallar:
- Hiçbir kayıt silinmez; target_snapshot, Job.authorization_snapshot ve EvidenceRecord değişmez.
- Yalnızca requires_reauthorization ve reauthorization_reason alanları yazılır.
- Hiçbir kayda yeni izin (private network onayı dahil) verilmez.
- İdempotent: tekrar çalıştırıldığında aynı sonucu üretir.
- Uygulama koduna (targets, netpolicy) bağımlı değildir; yalnızca snapshot şemasına bakar.
  Politika ve hedef değişikliklerinin güncel değerlendirmesi Authorization.review() ve
  `manage.py review_authorizations` ile yapılır.
"""
from django.db import migrations

TARGET_SCHEMA = "qa-target-2"
LEGACY_REASON = "legacy target snapshot (pre-0.18.1); create a new authorization"


def legacy_reason(snapshot):
    """Eski snapshot'ın neden geçersiz olduğunu açıklar; geçerli şemada None döner."""
    if not isinstance(snapshot, dict) or not snapshot:
        return "missing target snapshot; create a new authorization"
    if snapshot.get("snapshot_schema") == TARGET_SCHEMA:
        return None
    # 0.18.0: {ip, port, protocol, server_name, ssh_host_key}; yeni alanlar eşitliği bozar
    missing = [k for k in ("snapshot_schema", "address_class", "ssh_host_key_sha256") if k not in snapshot]
    return f"{LEGACY_REASON} (missing: {', '.join(missing)})"[:200]


def flag_legacy(apps, schema_editor):
    Authorization = apps.get_model("scans", "Authorization")
    for auth in Authorization.objects.filter(asset__scope="remote", mode__in=("tls", "ssh")).only("pk", "target_snapshot", "requires_reauthorization", "reauthorization_reason"):
        reason = legacy_reason(auth.target_snapshot)
        if reason and (not auth.requires_reauthorization or auth.reauthorization_reason != reason):
            Authorization.objects.filter(pk=auth.pk).update(requires_reauthorization=True, reauthorization_reason=reason)


class Migration(migrations.Migration):

    dependencies = [
        ("scans", "0009_authorization_private_network"),
    ]

    operations = [
        # Geri alma işlemi bilinçli olarak boştur: işaretler yalnızca bilgi amaçlıdır
        migrations.RunPython(flag_legacy, migrations.RunPython.noop),
    ]
