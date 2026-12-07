from django.core.management.base import BaseCommand, CommandError
from scans.job_retry import republish_lab

class Command(BaseCommand):
    help = "Republish a never-claimed authorized lab job (maximum three attempts)."
    def add_arguments(self, parser):
        parser.add_argument("job_id", type=int)
    def handle(self, *args, **opts):
        if not republish_lab(opts["job_id"]):
            raise CommandError("Republish rejected or delivery uncertain; inspect job state")
        self.stdout.write("Message published; execution is not guaranteed")
