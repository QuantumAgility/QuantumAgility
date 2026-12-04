from django.core.management.base import BaseCommand,CommandError
from scans.models import Scan
from scans.methodology import register,record_methods,MethodResult
class Command(BaseCommand):
    def handle(self,*args,**kwargs):
        register()
        for scan in Scan.objects.all(): record_methods(scan)
        rows=list(MethodResult.objects.select_related("scan","method"))
        if not all(r.verify() for r in rows): raise CommandError("Integrity mismatch")
        from collections import Counter
        self.stdout.write(str(dict(Counter(r.record["status"] for r in rows))))
        self.stdout.write(f"Verified records: {len(rows)}")
