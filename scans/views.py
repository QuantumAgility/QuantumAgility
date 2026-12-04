from django.contrib.admin.views.decorators import staff_member_required
from django.shortcuts import render
from rest_framework import serializers,viewsets
from .models import Scan
class ScanSerializer(serializers.ModelSerializer):
    class Meta:
        model=Scan
        fields=("id","mode","target","created","evidence","assessment")
class ScanViewSet(viewsets.ReadOnlyModelViewSet):
    queryset=Scan.objects.all()
    serializer_class=ScanSerializer
@staff_member_required
def dashboard(request):
    return render(request,"dashboard.html",{"scans":Scan.objects.all()[:50],"count":Scan.objects.count()})
