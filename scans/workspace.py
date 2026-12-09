from django.contrib.admin.views.decorators import staff_member_required
from django.shortcuts import render,get_object_or_404,redirect
from django.http import Http404,HttpResponseBadRequest,HttpResponseForbidden,JsonResponse
from django import forms
from django.conf import settings
from django.utils import timezone
from django.views.decorators.http import require_http_methods
from .authorization import LAB_MODES
from .models import Asset,Authorization,Methodology,EvidenceRecord,Scan

class AssetForm(forms.ModelForm):
    class Meta:
        model=Asset
        fields=("name","scope","authorization_note","enabled","target_ip","protocol","port","server_name","ssh_host_key")
    def clean(self):
        d=super().clean()
        if d.get("scope")=="remote":
            from .targets import target_config
            # Doğrulanmış ve küçük harfe normalize edilmiş SNI veritabanına yazılır
            target=target_config(Asset(**{k:v for k,v in d.items()}))
            d["server_name"]=target["server_name"]
            # SSH için kullanıcı girdisi yerine kanonik anahtar saklanır; TLS asset'inde anahtar tutulmaz
            d["ssh_host_key"]=target["ssh_host_key"]
        return d
class AuthorizationForm(forms.ModelForm):
    class Meta:
        model=Authorization
        fields=("asset","mode","reference","valid_until")
        widgets={"valid_until":forms.DateTimeInput(attrs={"type":"datetime-local"})}
    def __init__(self,*a,**kw):
        super().__init__(*a,**kw)
        self.fields["asset"].queryset=Asset.objects.filter(enabled=True)
        if settings.QA_CONTAINER_MODE and not settings.QA_ACTIVE_SCANNER: self.fields["mode"].choices=[(v,l) for v,l in self.fields["mode"].choices if v in LAB_MODES]
    def clean(self):
        d=super().clean(); a=d.get("asset"); m=d.get("mode"); t=d.get("valid_until")
        if a and m and a.scope=='remote':
            from .targets import target_config
            if not settings.QA_ACTIVE_SCANNER or target_config(a)['protocol']!=m: raise forms.ValidationError('Target protocol mismatch')
        elif a and m and (a.scope!=("lab" if m in LAB_MODES else "local") or (settings.QA_CONTAINER_MODE and m not in LAB_MODES)): raise forms.ValidationError("Scope or mode not supported")
        if t and t<=timezone.now(): raise forms.ValidationError("Expiry must be in the future")
        return d
class PrivateApprovalForm(forms.Form):
    justification=forms.CharField(max_length=2000,widget=forms.Textarea(attrs={"rows":2}))
    valid_until=forms.DateTimeField(widget=forms.DateTimeInput(attrs={"type":"datetime-local"}))
@staff_member_required
@require_http_methods(["GET","HEAD","POST"])
def workspace(request,section):
    models={"assets":Asset,"authorizations":Authorization,"methodology":Methodology,"audit":EvidenceRecord,"reports":Scan}
    if section not in models: raise Http404()
    model=models[section]; can_view=request.user.is_superuser or request.user.has_perm("scans.view_"+model._meta.model_name)
    if section!="reports" and not can_view: return HttpResponseForbidden()
    form=None
    if section=="assets" and request.user.has_perm("scans.add_asset"): form=AssetForm(request.POST if request.method=="POST" else None)
    if section=="authorizations" and request.user.is_superuser: form=AuthorizationForm(request.POST if request.method=="POST" else None)
    if request.method=="POST":
        if section=="authorizations" and request.user.is_superuser and "revoke" in request.POST:
            a=get_object_or_404(Authorization,pk=request.POST["revoke"]); a.revoked=True;a.save(update_fields=["revoked"]);return redirect("/workspace/authorizations/")
        if section=="authorizations" and "approve_private" in request.POST:
            # Private ağ izni yalnızca superuser tarafından, gerekçe ve süre ile verilir
            if not request.user.is_superuser: return HttpResponseForbidden()
            a=get_object_or_404(Authorization,pk=request.POST["approve_private"])
            approval=PrivateApprovalForm(request.POST)
            if not approval.is_valid(): return HttpResponseBadRequest("Justification and expiry are required")
            try:
                a.approve_private(request.user,approval.cleaned_data["justification"],approval.cleaned_data["valid_until"])
            except (PermissionError,ValueError) as exc:
                return HttpResponseBadRequest(str(exc))
            return redirect("/workspace/authorizations/")
        if section=="authorizations" and request.user.is_superuser and "revoke_private" in request.POST:
            a=get_object_or_404(Authorization,pk=request.POST["revoke_private"]); a.private_network_revoked=True; a.save(update_fields=["private_network_revoked"]); return redirect("/workspace/authorizations/")
        if form is None: return HttpResponseForbidden()
        if form.is_valid():
            obj=form.save(commit=False)
            if section=="authorizations":
                obj.approved_by=request.user
                if obj.asset.scope=='remote':
                    from .targets import target_config
                    obj.target_snapshot=target_config(obj.asset)
            obj.save();return redirect("/workspace/"+section+"/")
    rows=model.objects.order_by("-pk")[:100]
    if section=="authorizations":
        # Durum her görüntülemede güncel politika ile yeniden hesaplanır
        rows=list(rows)
        for r in rows:
            r.status_ok,r.status_reason=r.review(r.mode)
            r.is_private=(r.target_snapshot or {}).get("address_class")=="private"
            r.private_ok,r.private_reason=r.private_approval_status()
    return render(request,"workspace.html",{"section":section,"rows":rows,"form":form,"private_form":PrivateApprovalForm() if section=="authorizations" and request.user.is_superuser else None})
@staff_member_required
def download(request,pk):
    scan=get_object_or_404(Scan,pk=pk)
    response=JsonResponse(scan.evidence)
    response["Content-Disposition"]=f"attachment; filename=qa-report-{pk}.json"
    return response
@staff_member_required
def report(request,pk):
    scan=get_object_or_404(Scan,pk=pk)
    import json
    signature_result=None
    signature_error=False
    if scan.mode in ("signing","full"):
        from .assurance_views import verify_lab_signatures
        try:
            if not scan.audit_record.verify(): raise ValueError("Evidence integrity mismatch")
            signature_result=verify_lab_signatures(scan.evidence)
        except Exception:
            signature_error=True
    from .assurance_views import lifecycle_counts
    lifecycle_summary=lifecycle_counts(scan.evidence) if scan.mode=="keys" else None
    return render(request,"report.html",{"lifecycle_summary":lifecycle_summary,"signature_result":signature_result,"signature_error":signature_error,"scan":scan,"raw":json.dumps(scan.evidence,indent=2),"methods":scan.methodresult_set.select_related("method")})
