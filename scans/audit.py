import hashlib,json
from django.db import models
from django.utils import timezone

def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf-8")).hexdigest()

class Asset(models.Model):
    name=models.CharField(max_length=120,unique=True)
    scope=models.CharField(max_length=32,choices=[("local","Local host"),("lab","Isolated lab"),("remote","Authorized endpoint")])
    target_ip=models.GenericIPAddressField(null=True,blank=True)
    protocol=models.CharField(max_length=3,choices=[('tls','TLS'),('ssh','SSH')],blank=True)
    port=models.PositiveIntegerField(null=True,blank=True)
    server_name=models.CharField(max_length=253,blank=True)
    ssh_host_key=models.TextField(blank=True,max_length=8192)
    authorization_note=models.TextField(blank=True)
    enabled=models.BooleanField(default=False)
    created=models.DateTimeField(auto_now_add=True)
    def __str__(self):
        return self.name

class EvidenceRecord(models.Model):
    scan=models.OneToOneField("scans.Scan",on_delete=models.PROTECT,related_name="audit_record")
    asset=models.ForeignKey(Asset,null=True,on_delete=models.PROTECT)
    manifest=models.JSONField()
    sha256=models.CharField(max_length=64)
    recorded=models.DateTimeField(auto_now_add=True)
    def verify(self):
        return self.sha256==digest(self.manifest) and self.manifest.get("evidence_sha256")==digest(self.scan.evidence) and self.manifest.get("assessment_sha256")==digest(self.scan.assessment)

REFERENCES={"tls":["RFC 8446","RFC 5280","FIPS 203"],"ssh":["RFC 4253"],"drill":["RFC 8446","FIPS 203"]}
def record_scan(scan,asset=None,authorization_snapshot=None):
    manifest={"schema":"qa-evidence-1","scan_id":scan.pk,"mode":scan.mode,"target":scan.target,
        "recorded_at":timezone.now().isoformat(),"source_version":scan.evidence.get("version",scan.evidence.get("drill_version")),
        "methodology_version":scan.assessment.get("assessment_version"),"references":REFERENCES.get(scan.mode,[]),
        "evidence_sha256":digest(scan.evidence),"assessment_sha256":digest(scan.assessment),
        "authorization_snapshot":authorization_snapshot,
        "validation_status":"not_independently_validated","provenance":"execution_capture" if authorization_snapshot else "retrospective_capture"}
    return EvidenceRecord.objects.get_or_create(scan=scan,defaults={"asset":asset,"manifest":manifest,"sha256":digest(manifest)})[0]
