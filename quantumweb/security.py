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

def client_ip(request):
    import ipaddress
    # HTTPS overlay exposes only Caddy, which overwrites incoming forwarding headers.
    from django.conf import settings
    value = request.META.get('REMOTE_ADDR')
    if settings.QA_HTTPS:
        value = request.META.get('HTTP_X_FORWARDED_FOR', value)
    try:
        return str(ipaddress.ip_address(value))
    except (ValueError, TypeError):
        return None
