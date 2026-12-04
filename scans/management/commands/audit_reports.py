from django.core.management.base import BaseCommand
from scans.models import Scan
from scans.audit import record_scan,EvidenceRecord
class Command(BaseCommand):
    help="Capture existing report hashes and verify stored evidence"
    def handle(self,*args,**kwargs):
        for scan in Scan.objects.all():
            record_scan(scan)
        records=list(EvidenceRecord.objects.select_related("scan"))
        failed=[r.pk for r in records if not r.verify()]
        self.stdout.write(f"Records: {len(records)}; verified: {len(records)-len(failed)}; mismatches: {failed}")
        if failed:
            from django.core.management.base import CommandError
            raise CommandError("Evidence mismatch")
