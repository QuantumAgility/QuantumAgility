from django.conf import settings
from django.db import models
from django.utils import timezone

LAB_MODES=("drill","validation","cross","wire","signing","keys","full")

class Authorization(models.Model):
    asset=models.ForeignKey("scans.Asset",on_delete=models.PROTECT)
    mode=models.CharField(max_length=16,choices=[("tls","TLS"),("ssh","SSH"),("drill","Fire Drill"),("validation","Validation Lab"),("cross","Cross Validation"),("wire","Wire Verification"),("signing","PQ Signing"),("keys","Key Lifecycle"),("full","Full Lab Assessment")])
    approved_by=models.ForeignKey(settings.AUTH_USER_MODEL,on_delete=models.PROTECT)
    reference=models.CharField(max_length=200)
    valid_until=models.DateTimeField()
    revoked=models.BooleanField(default=False)
    created=models.DateTimeField(auto_now_add=True)

    target_snapshot=models.JSONField(default=dict,blank=True)

    def permits(self,mode):
        if mode in ('tls','ssh') and self.asset.scope=='remote':
            from .targets import target_config
            from django.core.exceptions import ValidationError
            try:
                target=target_config(self.asset)
            except ValidationError:
                return False
            return bool(settings.QA_ACTIVE_SCANNER and self.asset.enabled and not self.revoked and self.valid_until>timezone.now() and self.reference.strip() and self.mode==mode==target['protocol'] and self.target_snapshot==target)
        return ((not settings.QA_CONTAINER_MODE or mode in LAB_MODES) and self.asset.enabled and not self.revoked and self.valid_until>timezone.now()
                and bool(self.reference.strip()) and self.mode==mode
                and self.asset.scope==("lab" if mode in LAB_MODES else "local")
                and mode in ("tls","ssh",*LAB_MODES))

    def snapshot(self):
        return {"authorization_id":self.pk,"asset_id":self.asset_id,"scope":self.asset.scope,
                "mode":self.mode,"target":self.target_snapshot,"approved_by_id":self.approved_by_id,"reference":self.reference,
                "valid_until":self.valid_until.isoformat(),"checked_at":timezone.now().isoformat()}
