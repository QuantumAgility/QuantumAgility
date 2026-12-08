"""Read-only inventory from existing scans; no scanner or signing-key access."""
from django.contrib.admin.views.decorators import staff_member_required
from django.views.decorators.http import require_safe
from django.views.decorators.cache import never_cache
from django.shortcuts import render, get_object_or_404
from django.http import HttpResponseForbidden, JsonResponse, HttpResponseBadRequest
from quantumagility.cbom import inventory, cyclonedx
from .models import Scan

def permitted(request):
    return request.user.has_perm("scans.view_scan")

@staff_member_required
@require_safe
@never_cache
def dashboard(request):
    if not permitted(request):
        return HttpResponseForbidden()
    rows=[]
    for scan in Scan.objects.filter(mode__in=("tls","ssh")).order_by("-pk")[:50]:
        try:
            data=inventory(scan.evidence)
        except (ValueError, TypeError, KeyError, AttributeError):
            data=None
        rows.append({"scan":scan,"inventory":data})
    return render(request,"cbom.html",{"rows":rows})

@staff_member_required
@require_safe
@never_cache
def download(request, pk, format):
    if not permitted(request):
        return HttpResponseForbidden()
    scan=get_object_or_404(Scan,pk=pk,mode__in=("tls","ssh"))
    if format not in ("native","cyclonedx"):
        return HttpResponseBadRequest("Unsupported format")
    try:
        data=(inventory if format=="native" else cyclonedx)(scan.evidence)
    except (ValueError, TypeError, KeyError, AttributeError):
        return HttpResponseBadRequest("Inventory unavailable")
    response=JsonResponse(data)
    response["Content-Disposition"]=f'attachment; filename="qa-cbom-{pk}-{format}.json"'
    return response
