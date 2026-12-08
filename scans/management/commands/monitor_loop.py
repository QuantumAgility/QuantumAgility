"""Opt-in scheduler process; no network scanning outside the existing worker."""
import time
from django.core.management.base import BaseCommand, CommandError
from django.db import close_old_connections
from scans.monitor_scheduler import tick

class Command(BaseCommand):
    help="Run monitoring ticks periodically in a dedicated operator-managed process."
    def add_arguments(self,parser):
        parser.add_argument("--interval",type=int,default=60)
        parser.add_argument("--once",action="store_true")
    def handle(self,*args,**options):
        interval=options["interval"]
        if not 30<=interval<=3600:
            raise CommandError("Interval must be between 30 and 3600 seconds")
        while True:
            close_old_connections()
            try:
                self.stdout.write(tick())
            finally:
                close_old_connections()
            if options["once"]:
                return
            time.sleep(interval)
