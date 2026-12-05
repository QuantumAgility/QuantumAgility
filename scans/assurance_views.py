from django.contrib.admin.views.decorators import staff_member_required
from django.shortcuts import render
from django.views.decorators.http import require_safe
from django.conf import settings
from django.http import Http404
from evidence_bundle import read, replay, verify
from pq_signing import verify as pq_verify
from strict_json import strict_loads
import json
from .models import Authorization,Job
REPORTS={"validation":"validation-v010.json","cross":"cross-v011.json","wire":"wire-v012.json","keys":"key-lifecycle-v015.json"}
@staff_member_required
@require_safe
def assurance(request,section):
    root=settings.BASE_DIR/"reports"
    data=None; error=None
    try:
        if section in REPORTS:
            data=strict_loads(read(root/REPORTS[section]))
            if section=="wire": data={"counts":data["counts"],"replay":replay(data)}
            elif section=="keys": data={"tests":data["tests"],"passed":data["passed"],"scope":data["scope"]}
            else: data={"counts":data["counts"],"limitations":data.get("limitations",[])}
        elif section=="evidence":
            # v0.13 legacy format açıkça etiketlenir; v0.14 yalnızca dual-v1 politikasıyla kabul edilir
            data={"classical":verify(root/"wire-v013.bundle.json",root/"evidence-public.pem",allow_legacy=True),"dual":pq_verify(root/"wire-v014.bundle.json",{"Ed25519":root/"evidence-public.pem","ML-DSA-65":root/"evidence-mldsa65-public.pem"},accepted_policies=frozenset({"dual-v1"}))}
        else: raise Http404()
    except Http404: raise
    except Exception as exc: error=type(exc).__name__
    mode={"evidence":"signing"}.get(section,section)
    return render(request,"assurance.html",{"mode":mode,"authorizations":[a for a in Authorization.objects.filter(mode=mode).select_related("asset") if a.permits(mode)],"jobs":Job.objects.filter(mode=mode)[:20],"section":section,"data":json.dumps(data,indent=2) if data is not None else None,"error":error})
