from django.shortcuts import redirect
from django.urls import reverse
from django.http import JsonResponse, HttpResponseForbidden
from two_factor.utils import default_device

class AdminOTPRequired:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = request.user
        path = request.path_info
        if user.is_authenticated and (user.is_superuser or (user.is_staff and path.startswith('/admin/'))):
            if path == reverse('two_factor:disable'):
                return HttpResponseForbidden('Administrator two-factor authentication cannot be disabled here.')
            if not user.is_verified():
                allowed = {reverse('two_factor:login'), reverse('logout'), '/admin/logout/'}
                if not default_device(user):
                    allowed.update({reverse('two_factor:setup'), reverse('two_factor:qr')})
                if path not in allowed:
                    if path.startswith('/api/'):
                        return JsonResponse({'detail':'Two-factor authentication required.'}, status=403)
                    return redirect('two_factor:login' if default_device(user) else 'two_factor:setup')
        return self.get_response(request)

def _ip(value):
    import ipaddress
    try:
        if not isinstance(value, str) or '%' in value:
            return None
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


class TrustedProxyHeaders:
    """Normalize forwarding metadata before Django SecurityMiddleware sees it."""
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        from django.conf import settings
        meta = request.META
        peer = _ip(meta.get('REMOTE_ADDR'))
        forwarded = meta.get('HTTP_X_FORWARDED_FOR')
        proto = meta.get('HTTP_X_FORWARDED_PROTO')
        for key in tuple(meta):
            if key.startswith('HTTP_X_FORWARDED_') or key in ('HTTP_FORWARDED', 'HTTP_X_REAL_IP'):
                meta.pop(key, None)
        if settings.QA_HTTPS and peer and peer in settings.QA_TRUSTED_PROXY_IPS:
            client = _ip(forwarded)
            if client is None or proto != 'https':
                from django.http import HttpResponseBadRequest
                return HttpResponseBadRequest('Invalid proxy metadata.')
            meta['HTTP_X_FORWARDED_FOR'] = client
            meta['HTTP_X_FORWARDED_PROTO'] = 'https'
        return self.get_response(request)


def client_ip(request):
    from django.conf import settings
    peer = _ip(request.META.get('REMOTE_ADDR'))
    if settings.QA_HTTPS and peer and peer in settings.QA_TRUSTED_PROXY_IPS:
        return _ip(request.META.get('HTTP_X_FORWARDED_FOR')) or peer
    return peer
