from django.db import models
from .audit import digest

class Methodology(models.Model):
    test_id=models.CharField(max_length=40)
    version=models.CharField(max_length=20)
    definition=models.JSONField()
    sha256=models.CharField(max_length=64)
    created=models.DateTimeField(auto_now_add=True)
    class Meta:
        constraints=[models.UniqueConstraint(fields=["test_id","version"],name="unique_method_version")]

class MethodResult(models.Model):
    scan=models.ForeignKey("scans.Scan",on_delete=models.PROTECT)
    method=models.ForeignKey(Methodology,on_delete=models.PROTECT)
    record=models.JSONField()
    sha256=models.CharField(max_length=64)
    created=models.DateTimeField(auto_now_add=True)
    class Meta:
        constraints=[models.UniqueConstraint(fields=["scan","method"],name="unique_scan_method")]
    def verify(self):
        return (digest(self.record)==self.sha256 and digest(self.method.definition)==self.method.sha256
                and self.record["method_sha256"]==self.method.sha256
                and self.record["evidence_sha256"]==digest(self.scan.evidence))

DEFINITIONS=[
("QA-TLS-001","tls","Hybrid key exchange observed",["RFC 8446 §4.2.8","NIST FIPS 203 (ML-KEM component only)"],"At least one completed forced hybrid exchange","No positive observation is inconclusive; identity trust is separate."),
("QA-TLS-002","tls","Certificate trust",["RFC 5280 §6","RFC 8446 §4.4.2"],"Scanner reports successful separate trust check","Does not independently validate every PKIX requirement."),
("QA-TLS-003","tls","Classical group availability",["RFC 8446 §4.2.8"],"At least one completed forced classical exchange","Availability is not evidence of a downgrade vulnerability."),
("QA-SSH-001","ssh","Authenticated hybrid transport",["RFC 4253 §7"],"Hybrid exchange completed with verified host key","RFC 4253 is transport background, not a hybrid algorithm specification."),
("QA-AGI-001","drill","Isolated switch and rollback",["RFC 8446 §4.2.8"],"Baseline, migration and rollback phases all pass","Ephemeral lab only; no production migration or downgrade claim."),
]
def register():
    for test_id,mode,title,refs,criterion,limits in DEFINITIONS:
        d={"test_id":test_id,"version":"1.0.0","mode":mode,"title":title,"references":refs,"criterion":criterion,"limitations":limits,"review_status":"internal_draft","evidence_requirement":"original scanner JSON; expected source version","reference_status":"candidate_mapping_not_conformance"}
        obj,_=Methodology.objects.get_or_create(test_id=test_id,version="1.0.0",defaults={"definition":d,"sha256":digest(d)})
        if obj.sha256!=digest(d) or digest(obj.definition)!=obj.sha256:
            raise ValueError("Method version conflict: "+test_id)

def evaluate(test_id,report):
    mode=report.get("mode")
    r=report.get("result",{})
    if test_id=="QA-AGI-001":
        if report.get("drill_version")!="0.4.0": return "INCONCLUSIVE",{}
        phases=report.get("phases",[])
        observed={"passed":report.get("passed"),"phases":[{"phase":p.get("phase"),"passed":p.get("passed")} for p in phases]}
        ok=report.get("passed") is True and [p.get("phase") for p in phases]==["baseline","migration","rollback"] and all(p.get("passed") is True for p in phases)
        return ("PASS" if ok else "FAIL" if report.get("passed") is False else "INCONCLUSIVE"),observed
    if report.get("version")!="0.2.0": return "INCONCLUSIVE",{}
    if test_id in ("QA-TLS-001","QA-TLS-003") and mode=="tls":
        key="verified_hybrid_groups" if test_id=="QA-TLS-001" else "verified_classical_groups"
        groups=r.get(key,[])
        return ("PASS" if groups else "INCONCLUSIVE"),{key:groups}
    if test_id=="QA-TLS-002" and mode=="tls":
        trust=r.get("certificate",{}).get("trust_verified")
        return ("PASS" if trust is True else "FAIL" if trust is False and r.get("baseline",{}).get("established") else "INCONCLUSIVE"),{"trust_verified":trust}
    if test_id=="QA-SSH-001" and mode=="ssh":
        status=r.get("status")
        return ("PASS" if status=="hybrid_verified" and r.get("host_key_verified") is True else "INCONCLUSIVE"),{"status":status,"host_key_verified":r.get("host_key_verified")}
    return "NOT_APPLICABLE",{}

def record_methods(scan):
    for m in Methodology.objects.filter(version="1.0.0"):
        if m.definition["mode"]!=scan.mode: continue
        if digest(m.definition)!=m.sha256: raise ValueError("Method integrity failure")
        status,observed=evaluate(m.test_id,scan.evidence)
        record={"test_id":m.test_id,"version":m.version,"method_sha256":m.sha256,"evidence_sha256":digest(scan.evidence),"status":status,"observed":observed,"validation_status":"not_independently_validated","evaluation_scope":"stored scanner report; not independent protocol verification"}
        MethodResult.objects.get_or_create(scan=scan,method=m,defaults={"record":record,"sha256":digest(record)})
