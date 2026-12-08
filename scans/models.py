from django.db import models
class Scan(models.Model):
    mode=models.CharField(max_length=16,choices=[("tls","TLS"),("ssh","SSH"),("drill","Fire Drill"),("validation","Validation Lab"),("cross","Cross Validation"),("wire","Wire Verification"),("signing","PQ Signing"),("keys","Key Lifecycle"),("full","Full Lab Assessment")])
    target=models.CharField(max_length=253)
    created=models.DateTimeField(auto_now_add=True)
    evidence=models.JSONField()
    assessment=models.JSONField(default=dict)
    class Meta:
        ordering=["-created"]

from .jobs import Job

from .audit import Asset,EvidenceRecord

from .authorization import Authorization

from .methodology import Methodology,MethodResult

from .security_events import SecurityEvent

from .worker_health import WorkerHealth
from .monitor_models import MonitorPlan, MonitorRun
