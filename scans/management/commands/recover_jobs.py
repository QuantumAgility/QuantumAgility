from django.core.management.base import BaseCommand, CommandError
from django.db import transaction, connection
from scans.job_state import expired_jobs, quarantine_expired, resolve_orphan, ORPHANED
from scans.models import Job

class Command(BaseCommand):
    help = "Report expired leases, quarantine them, or resolve a stopped orphan."

    def add_arguments(self, parser):
        group = parser.add_mutually_exclusive_group()
        group.add_argument("--apply", action="store_true")
        group.add_argument("--resolve", type=int)
        parser.add_argument("--confirm-execution-stopped", action="store_true")

    def handle(self, *args, **opts):
        if opts["resolve"] is not None:
            if not opts["confirm_execution_stopped"]:
                raise CommandError("Confirm worker, subprocess, probe and egress grant are stopped")
            with transaction.atomic():
                with connection.cursor() as cursor:
                    cursor.execute("SELECT pg_advisory_xact_lock(60401)")
                if not resolve_orphan(opts["resolve"]):
                    raise CommandError("Job is not orphaned")
            self.stdout.write("Orphan resolved; no retry published")
        elif opts["apply"]:
            self.stdout.write(f"Quarantined {quarantine_expired()} job(s)")
        else:
            self.stdout.write(f"Expired: {expired_jobs().count()}; quarantined: {Job.objects.filter(status=ORPHANED).count()}")
