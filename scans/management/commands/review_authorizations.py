"""Remote authorization'ları güncel politika ve hedefe göre yeniden değerlendirir.

Yalnızca requires_reauthorization ve reauthorization_reason alanlarını günceller;
snapshot'ları, onayları ve kanıt kayıtlarını değiştirmez, hiçbir kayda izin vermez.
İdempotenttir; --dry-run ile yalnızca raporlar.
"""
from django.core.management.base import BaseCommand
from scans.models import Authorization


class Command(BaseCommand):
    help = "Re-evaluate remote authorizations under the current network policy (flags only)."

    def add_arguments(self, parser):
        parser.add_argument("--dry-run", action="store_true")

    def handle(self, *args, dry_run=False, **options):
        changed = 0
        rows = Authorization.objects.select_related("asset").filter(asset__scope="remote", mode__in=("tls", "ssh"), revoked=False)
        for auth in rows:
            allowed, reason = auth.review(auth.mode)
            flag, text = (not allowed), ("" if allowed else reason[:200])
            self.stdout.write(f"authorization {auth.pk}: {'ok' if allowed else 'REAUTHORIZE'} {text}".rstrip())
            if (auth.requires_reauthorization, auth.reauthorization_reason) != (flag, text):
                changed += 1
                if not dry_run:
                    Authorization.objects.filter(pk=auth.pk).update(requires_reauthorization=flag, reauthorization_reason=text)
        self.stdout.write(f"{'would update' if dry_run else 'updated'} {changed} authorization(s)")
