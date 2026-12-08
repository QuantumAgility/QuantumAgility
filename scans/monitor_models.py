from django.db import models
from django.conf import settings
from django.utils import timezone

class MonitorPlan(models.Model):
    authorization=models.ForeignKey("scans.Authorization",on_delete=models.PROTECT)
    owner=models.ForeignKey(settings.AUTH_USER_MODEL,on_delete=models.PROTECT)
    enabled=models.BooleanField(default=False)
    interval_hours=models.PositiveSmallIntegerField(choices=[(1,"Hourly"),(24,"Daily"),(168,"Weekly")],default=24)
    next_due=models.DateTimeField(default=timezone.now,db_index=True)
    policy=models.JSONField()
    last_status=models.CharField(max_length=200,blank=True)

class MonitorRun(models.Model):
    plan=models.ForeignKey(MonitorPlan,on_delete=models.PROTECT)
    job=models.OneToOneField("scans.Job",on_delete=models.PROTECT)
    policy=models.JSONField()
    created=models.DateTimeField(auto_now_add=True)
    processed=models.BooleanField(default=False)
    result=models.JSONField(default=dict)
