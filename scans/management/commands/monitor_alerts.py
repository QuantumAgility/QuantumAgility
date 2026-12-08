import json
from django.core.management.base import BaseCommand, CommandError
from scans.monitor_notifications import alerts
class Command(BaseCommand):
    help="Export local monitoring alerts as JSON for an external notification relay."
    def add_arguments(self,parser):
        parser.add_argument("--after",type=int,default=0)
        parser.add_argument("--limit",type=int,default=100)
    def handle(self,*args,**options):
        try:
            self.stdout.write(json.dumps(alerts(options["after"],options["limit"])))
        except ValueError as exc:
            raise CommandError(str(exc)) from exc
