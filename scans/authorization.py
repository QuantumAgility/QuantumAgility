from django.conf import settings
from django.db import models
from django.utils import timezone
from .targets import TARGET_SCHEMA, snapshot_digest, snapshot_shape_error

LAB_MODES=("drill","validation","cross","wire","signing","keys","full")


class ReauthorizationRequired(PermissionError):
    """Yetki mevcut politika veya hedefle artık uyuşmuyor; yeni bir authorization gerekir."""


class Authorization(models.Model):
    asset=models.ForeignKey("scans.Asset",on_delete=models.PROTECT)
    mode=models.CharField(max_length=16,choices=[("tls","TLS"),("ssh","SSH"),("drill","Fire Drill"),("validation","Validation Lab"),("cross","Cross Validation"),("wire","Wire Verification"),("signing","PQ Signing"),("keys","Key Lifecycle"),("full","Full Lab Assessment")])
    approved_by=models.ForeignKey(settings.AUTH_USER_MODEL,on_delete=models.PROTECT)
    reference=models.CharField(max_length=200)
    valid_until=models.DateTimeField()
    revoked=models.BooleanField(default=False)
    created=models.DateTimeField(auto_now_add=True)

    target_snapshot=models.JSONField(default=dict,blank=True)

    # Private ağ (RFC 1918) izni: asset tanımından ayrı, açık ve superuser onaylı
    private_network_approved_by=models.ForeignKey(settings.AUTH_USER_MODEL,null=True,blank=True,on_delete=models.PROTECT,related_name="private_network_approvals")
    private_network_justification=models.TextField(blank=True)
    private_network_approved_at=models.DateTimeField(null=True,blank=True)
    private_network_valid_until=models.DateTimeField(null=True,blank=True)
    # Onay, kanonik hedef snapshot'ının SHA-256 özetine bağlanır (IP, port, protokol, SNI, SSH parmak izi, şema)
    private_network_target_sha256=models.CharField(max_length=64,blank=True)
    private_network_revoked=models.BooleanField(default=False)

    # Migration veya review_authorizations komutunun kaydettiği bulgu (yalnızca bilgi amaçlı;
    # asıl karar her seferinde review() ile yeniden hesaplanır)
    requires_reauthorization=models.BooleanField(default=False)
    reauthorization_reason=models.CharField(max_length=200,blank=True)

    def private_approval_status(self):
        """Private onayının geçerliliği: (geçerli mi, neden). Her değerlendirmede tamamen yeniden hesaplanır."""
        if snapshot_shape_error(self.target_snapshot): return False,"malformed target snapshot"
        if not self.private_network_approved_by_id: return False,"private network approval missing"
        if self.private_network_revoked: return False,"private network approval revoked"
        if not self.private_network_approved_by.is_superuser or not self.private_network_approved_by.is_active: return False,"private network approver is not an active superuser"
        if not self.private_network_justification.strip() or not self.private_network_approved_at: return False,"private network approval incomplete"
        if not self.private_network_valid_until or self.private_network_valid_until<=timezone.now(): return False,"private network approval expired"
        # Authorization sonradan kısaltılmışsa onay da en fazla authorization kadar geçerlidir
        if self.private_network_valid_until>self.valid_until: return False,"private network approval outlives the authorization"
        if self.private_network_target_sha256!=snapshot_digest(self.target_snapshot): return False,"private network approval bound to a different target"
        return True,""

    def approve_private(self,user,justification,valid_until):
        """Superuser'ın bu authorization'ın private hedefine açık izni. Hedef bilgisi onaya bağlanır."""
        if not (user.is_superuser and user.is_active): raise PermissionError("only an active superuser can approve private network access")
        if snapshot_shape_error(self.target_snapshot): raise ValueError("authorization has a malformed target snapshot")
        if self.asset.scope!='remote' or self.target_snapshot['address_class']!='private': raise ValueError("authorization does not target a private network")
        if self.revoked or self.valid_until<=timezone.now(): raise ValueError("authorization is revoked or expired")
        if not str(justification or '').strip(): raise ValueError("justification is required")
        if valid_until<=timezone.now() or valid_until>self.valid_until: raise ValueError("private approval must expire in the future and not after the authorization")
        self.private_network_approved_by=user
        self.private_network_justification=str(justification).strip()
        self.private_network_approved_at=timezone.now()
        self.private_network_valid_until=valid_until
        self.private_network_target_sha256=snapshot_digest(self.target_snapshot)
        self.private_network_revoked=False
        self.save(update_fields=["private_network_approved_by","private_network_justification","private_network_approved_at","private_network_valid_until","private_network_target_sha256","private_network_revoked"])

    def review(self,mode=None,policy=None):
        """Yetkinin şu anki politika altındaki durumu: (izin var mı, neden). Her çağrıda yeniden hesaplanır."""
        mode=mode or self.mode
        if not self.asset.enabled: return False,"asset disabled"
        if self.revoked: return False,"authorization revoked"
        if self.valid_until<=timezone.now(): return False,"authorization expired"
        if not self.reference.strip(): return False,"authorization reference missing"
        if self.mode!=mode: return False,"mode mismatch"
        if mode in ('tls','ssh') and self.asset.scope=='remote':
            # Kalıcı ve eylem gerektiren nedenler (eski/bozuk snapshot) geçici durumdan (scanner kapalı)
            # önce raporlanır; aksi halde review_authorizations migration'ın kaydettiği nedeni ezer
            snap=self.target_snapshot
            if not isinstance(snap,dict) or not snap: return False,"missing or malformed target snapshot"
            if snap.get('snapshot_schema')!=TARGET_SCHEMA: return False,"legacy target snapshot (pre-0.18.1); create a new authorization"
            shape=snapshot_shape_error(snap)
            if shape: return False,f"malformed target snapshot: {shape}"
            if not settings.QA_ACTIVE_SCANNER: return False,"active scanner disabled"
            from .targets import target_config
            from django.core.exceptions import ValidationError
            try:
                target=target_config(self.asset,policy=policy)
            except ValidationError as exc:
                return False,("target rejected by current policy: "+" ".join(exc.messages))[:200]
            if target['protocol']!=mode: return False,"protocol mismatch"
            if target!=snap: return False,mismatch_reason(snap,target)
            if target['address_class']=='private':
                ok,reason=self.private_approval_status()
                if not ok: return False,reason
            return True,""
        allowed=((not settings.QA_CONTAINER_MODE or mode in LAB_MODES)
                 and self.asset.scope==("lab" if mode in LAB_MODES else "local")
                 and mode in ("tls","ssh",*LAB_MODES))
        return (True,"") if allowed else (False,"scope or mode not supported")

    def permits(self,mode,policy=None):
        return self.review(mode,policy=policy)[0]

    def snapshot(self,policy=None):
        """Job ve evidence için yetki snapshot'ı. Remote hedefte kullanılan ağ politikasının özeti de eklenir."""
        private=None; network_policy=None
        snap=self.target_snapshot if isinstance(self.target_snapshot,dict) else {}
        if snap.get('address_class')=='private':
            ok,_=self.private_approval_status()
            private={"approved":ok,"approved_by_id":self.private_network_approved_by_id,"justification":self.private_network_justification,
                     "approved_at":self.private_network_approved_at.isoformat() if self.private_network_approved_at else None,
                     "valid_until":self.private_network_valid_until.isoformat() if self.private_network_valid_until else None,
                     "target_sha256":self.private_network_target_sha256}
        if self.asset.scope=='remote':
            from netpolicy import NetworkPolicyError, load_policy, policy_record
            try:
                network_policy=policy_record(policy if policy is not None else load_policy(settings.QA_NETWORK_POLICY))
            except NetworkPolicyError:
                network_policy=None
        return {"authorization_id":self.pk,"asset_id":self.asset_id,"scope":self.asset.scope,
                "mode":self.mode,"target":self.target_snapshot,"approved_by_id":self.approved_by_id,"reference":self.reference,
                "valid_until":self.valid_until.isoformat(),"private_network":private,"network_policy":network_policy,"checked_at":timezone.now().isoformat()}


def mismatch_reason(snapshot,current):
    """Snapshot ile güncel hedef arasındaki farkı kullanıcıya anlaşılır biçimde açıklar."""
    changed=sorted(k for k in set(snapshot)|set(current) if snapshot.get(k)!=current.get(k))
    if changed==['server_name'] and str(snapshot.get('server_name','')).lower()==current.get('server_name'):
        return "server name normalization changed the target; create a new authorization"
    if {'ssh_host_key','ssh_host_key_sha256'}&set(changed): return "SSH host key changed; create a new authorization"
    if {'ip','port','protocol'}&set(changed): return "target address, port or protocol changed"
    if 'address_class' in changed: return "target address class changed"
    return ("target changed: "+", ".join(changed))[:200]
