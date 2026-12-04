from django.db import models
class Job(models.Model):
    mode=models.CharField(max_length=8,choices=[("tls","TLS"),("ssh","SSH"),("drill","Fire Drill")])
    status=models.CharField(max_length=16,default="queued")
    created=models.DateTimeField(auto_now_add=True)
    scan=models.ForeignKey("scans.Scan",null=True,on_delete=models.SET_NULL)
    authorization=models.ForeignKey("scans.Authorization",null=True,on_delete=models.PROTECT)
    requested_by=models.ForeignKey("auth.User",null=True,on_delete=models.PROTECT)
    authorization_snapshot=models.JSONField(default=dict)
    error=models.CharField(max_length=200,blank=True)
    class Meta:
        ordering=["-created"]
