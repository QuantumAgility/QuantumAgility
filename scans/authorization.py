from django.conf import settings
from django.db import models
from django.utils import timezone

class Authorization(models.Model):
    asset=models.ForeignKey("scans.Asset",on_delete=models.PROTECT)
    mode=models.CharField(max_length=8,choices=[("tls","TLS"),("ssh","SSH"),("drill","Fire Drill")])
    approved_by=models.ForeignKey(settings.AUTH_USER_MODEL,on_delete=models.PROTECT)
    reference=models.CharField(max_length=200)
    valid_until=models.DateTimeField()
    revoked=models.BooleanField(default=False)
    created=models.DateTimeField(auto_now_add=True)

    def permits(self,mode):
        return ((not settings.QA_CONTAINER_MODE or mode=="drill") and self.asset.enabled and not self.revoked and self.valid_until>timezone.now()
                and bool(self.reference.strip()) and self.mode==mode
                and self.asset.scope==("lab" if mode=="drill" else "local")
                and mode in ("tls","ssh","drill"))

    def snapshot(self):
        return {"authorization_id":self.pk,"asset_id":self.asset_id,"scope":self.asset.scope,
                "mode":self.mode,"approved_by_id":self.approved_by_id,"reference":self.reference,
                "valid_until":self.valid_until.isoformat(),"checked_at":timezone.now().isoformat()}
