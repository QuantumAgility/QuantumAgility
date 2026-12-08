from django.contrib import admin
from .models import Scan
@admin.register(Scan)
class ScanAdmin(admin.ModelAdmin):
    list_display=("id","mode","target","created")
    readonly_fields=("mode","target","created","evidence","assessment")
    def has_add_permission(self,request): return False
    def has_change_permission(self,request,obj=None): return False

from .audit import Asset,EvidenceRecord
admin.site.register(Asset)
@admin.register(EvidenceRecord)
class EvidenceAdmin(admin.ModelAdmin):
    list_display=("scan","recorded","sha256")
    readonly_fields=("scan","asset","manifest","sha256","recorded")
    def has_add_permission(self,request): return False
    def has_change_permission(self,request,obj=None): return False
    def has_delete_permission(self,request,obj=None): return False

from .authorization import Authorization
@admin.register(Authorization)
class AuthorizationAdmin(admin.ModelAdmin):
    list_display=("asset","mode","approved_by","valid_until","revoked")
    exclude=("approved_by",)
    def save_model(self,request,obj,form,change):
        if not change: obj.approved_by=request.user
        super().save_model(request,obj,form,change)
    def has_add_permission(self,request): return request.user.is_superuser
    def has_change_permission(self,request,obj=None): return request.user.is_superuser
    def has_delete_permission(self,request,obj=None): return False

from .methodology import Methodology,MethodResult
class RegistryReadOnly(admin.ModelAdmin):
    def has_add_permission(self,request): return False
    def has_change_permission(self,request,obj=None): return False
    def has_delete_permission(self,request,obj=None): return False
@admin.register(Methodology)
class MethodAdmin(RegistryReadOnly):
    list_display=("test_id","version","sha256")
@admin.register(MethodResult)
class ResultAdmin(RegistryReadOnly):
    list_display=("scan","method","created")

from .models import MonitorPlan, MonitorRun
@admin.register(MonitorPlan)
class MonitorPlanAdmin(admin.ModelAdmin):
    list_display=("authorization","enabled","interval_hours","next_due","last_status")
    readonly_fields=("last_status",)
    exclude=("owner",)
    def save_model(self,request,obj,form,change):
        obj.owner=request.user
        super().save_model(request,obj,form,change)
    def has_add_permission(self,request): return request.user.is_superuser and request.user.is_verified()
    def has_change_permission(self,request,obj=None): return request.user.is_superuser and request.user.is_verified()
    def has_delete_permission(self,request,obj=None): return False

@admin.register(MonitorRun)
class MonitorRunAdmin(RegistryReadOnly):
    list_display=("plan","job","created","processed")
    readonly_fields=("plan","job","policy","created","processed","result")
