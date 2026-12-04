from django.contrib import admin
from .models import Scan
@admin.register(Scan)
class ScanAdmin(admin.ModelAdmin):
    list_display=("id","mode","target","created")
    readonly_fields=("mode","target","created","evidence","assessment")
    def has_add_permission(self,request): return False
    def has_change_permission(self,request,obj=None): return False
