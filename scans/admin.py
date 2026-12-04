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
