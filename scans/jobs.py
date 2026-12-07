from django.db import models
class Job(models.Model):
    mode=models.CharField(max_length=16,choices=[("tls","TLS"),("ssh","SSH"),("drill","Fire Drill"),("validation","Validation Lab"),("cross","Cross Validation"),("wire","Wire Verification"),("signing","PQ Signing"),("keys","Key Lifecycle"),("full","Full Lab Assessment")])
    status=models.CharField(max_length=16,default="queued")
    owner_token=models.UUIDField(null=True,editable=False)
    heartbeat_at=models.DateTimeField(null=True,editable=False)
    lease_until=models.DateTimeField(null=True,editable=False,db_index=True)
    deadline_at=models.DateTimeField(null=True,editable=False,db_index=True)
    publish_retries=models.PositiveSmallIntegerField(default=0,editable=False)
    created=models.DateTimeField(auto_now_add=True)
    scan=models.ForeignKey("scans.Scan",null=True,on_delete=models.SET_NULL)
    authorization=models.ForeignKey("scans.Authorization",null=True,on_delete=models.PROTECT)
    requested_by=models.ForeignKey("auth.User",null=True,on_delete=models.PROTECT)
    authorization_snapshot=models.JSONField(default=dict)
    error=models.CharField(max_length=200,blank=True)
    class Meta:
        ordering=["-created"]
