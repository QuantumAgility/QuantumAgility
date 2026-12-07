from .job_state import ACTIVE_STATES
from .worker_health import snapshot
from django.contrib.admin.views.decorators import staff_member_required
from django.shortcuts import render
from django.conf import settings
from rest_framework import serializers,viewsets
from .models import Scan,Job,Authorization
class ScanSerializer(serializers.ModelSerializer):
    class Meta:
        model=Scan
        fields=("id","mode","target","created","evidence","assessment")
class ScanViewSet(viewsets.ReadOnlyModelViewSet):
    queryset=Scan.objects.all()
    serializer_class=ScanSerializer
@staff_member_required
def dashboard(request):
    return render(request,"dashboard.html",{"worker_health":snapshot(),"active_jobs":Job.objects.filter(status__in=ACTIVE_STATES).exists(),"container_mode":settings.QA_CONTAINER_MODE and not settings.QA_ACTIVE_SCANNER,"scans":Scan.objects.all()[:50],"count":Scan.objects.count(),"jobs":Job.objects.all()[:20],"authorizations":[a for a in Authorization.objects.select_related("asset") if a.permits(a.mode)]})
