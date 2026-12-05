from django.contrib.auth.decorators import login_required
from django.http import HttpResponseForbidden
from django.shortcuts import render
from django.views.decorators.http import require_safe
from axes.models import AccessLog, AccessFailureLog

@login_required
@require_safe
def security_dashboard(request):
    if not request.user.is_superuser or not request.user.is_verified():
        return HttpResponseForbidden()
    return render(request, 'security_dashboard.html', {
        'successes': AccessLog.objects.order_by('-attempt_time')[:100],
        'failures': AccessFailureLog.objects.order_by('-attempt_time')[:100],
    })
