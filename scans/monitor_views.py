from django.contrib.admin.views.decorators import staff_member_required
from django.views.decorators.http import require_safe
from django.views.decorators.cache import never_cache
from django.http import HttpResponseForbidden
from django.shortcuts import render
from .models import MonitorPlan, MonitorRun

@staff_member_required
@require_safe
@never_cache
def dashboard(request):
    if not request.user.is_superuser:
        return HttpResponseForbidden()
    return render(request,"monitoring.html",{"plans":MonitorPlan.objects.order_by("next_due")[:100],"runs":MonitorRun.objects.select_related("job").order_by("-pk")[:100]})
