from django.contrib.admin.views.decorators import staff_member_required
from django.shortcuts import render
from django.views.decorators.http import require_safe
from django.conf import settings
from django.http import Http404
from evidence_bundle import read, replay, verify
from pq_signing import verify as pq_verify
from strict_json import strict_loads
import json
import tempfile
from pathlib import Path
from .models import Authorization,Job,Scan
REPORTS={"validation":"validation-v010.json","cross":"cross-v011.json","wire":"wire-v012.json","keys":"key-lifecycle-v015.json"}
def lifecycle_counts(report):
    tests=report.get("tests",[])
    return {"PASS":sum(t.get("passed") is True for t in tests),"FAIL":sum(t.get("passed") is False for t in tests),"INCONCLUSIVE":sum(t.get("passed") is not True and t.get("passed") is not False for t in tests)}

def verify_lab_signatures(report):
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        bundle=d/"bundle.json"
        bundle.write_text(json.dumps(report["bundle"]))
        keys={}
        for alg in ("Ed25519","ML-DSA-65"):
            keys[alg]=d/(alg+".pem")
            keys[alg].write_text(report["public_keys"][alg])
        data=pq_verify(bundle,keys,accepted_policies=frozenset({"dual-v1"}))
    data["scope"]="Ephemeral lab keys from stored evidence; not independent signer trust or operator identity."
    return data

@staff_member_required
@require_safe
def assurance(request,section):
    root=settings.BASE_DIR/"reports"
    data=None; error=None
    mode={"evidence":"signing"}.get(section,section)
    if section not in REPORTS and section!="evidence": raise Http404()
    history=Scan.objects.filter(mode=mode,job__status="completed").distinct().order_by("-created","-pk")
    selected=request.GET.get("report")
    if selected is not None:
        if not selected.isascii() or not selected.isdecimal() or len(selected)>18: raise Http404()
        latest=history.filter(pk=int(selected)).first()
        if latest is None: raise Http404()
    else:
        latest=history.first()
    source="database" if latest else "legacy"
    empty=False
    try:
        if latest:
            if not latest.audit_record.verify(): raise ValueError("Evidence integrity mismatch")
            report=latest.evidence
            if section=="evidence":
                data=verify_lab_signatures(report)
            elif section=="wire":
                data={"counts":report["counts"],"cases":replay(report),"limitations":report.get("limitations",[])}
            else:
                data=report
        elif section in REPORTS:
            data=strict_loads(read(root/REPORTS[section]))
            if section=="wire": data={"counts":data["counts"],"replay":replay(data)}
            elif section=="keys": data={"tests":data["tests"],"passed":data["passed"],"scope":data["scope"]}
            else: data={"counts":data["counts"],"limitations":data.get("limitations",[])}
        elif section=="evidence":
            # v0.13 legacy format açıkça etiketlenir; v0.14 yalnızca dual-v1 politikasıyla kabul edilir
            data={"classical":verify(root/"wire-v013.bundle.json",root/"evidence-public.pem",allow_legacy=True),"dual":pq_verify(root/"wire-v014.bundle.json",{"Ed25519":root/"evidence-public.pem","ML-DSA-65":root/"evidence-mldsa65-public.pem"},accepted_policies=frozenset({"dual-v1"}))}
        else: raise Http404()
    except FileNotFoundError:
        if latest: error="FileNotFoundError"
        else: empty=True
    except Http404: raise
    except Exception as exc: error=type(exc).__name__
    if data is not None and section=="keys":
        data={**data,"counts":lifecycle_counts(data)}
    return render(request,"assurance.html",{"mode":mode,"authorizations":[a for a in Authorization.objects.filter(mode=mode).select_related("asset") if a.permits(mode)],"jobs":Job.objects.filter(mode=mode)[:20],"section":section,"data":json.dumps(data,indent=2) if data is not None else None,"error":error,"latest":latest,"source":source,"empty":empty,"result":data,"history":history[:20]})
