from django.core.management.base import BaseCommand
from scans.monitor_scheduler import tick
class Command(BaseCommand):
    help="Process monitoring results and submit at most one authorized due scan."
    def handle(self,*args,**options):
        self.stdout.write(tick())
