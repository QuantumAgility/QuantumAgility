from django.utils import timezone
from quantumweb.security import client_ip

def device_labels(agent):
    os = next((label for token,label in [('iPhone','iOS'),('iPad','iPadOS'),('Android','Android'),('Windows','Windows'),('Macintosh','macOS'),('Linux','Linux')] if token in agent), 'Unknown')
    browser = next((label for token,label in [('Edg','Edge'),('OPR/','Opera'),('CriOS','Chrome'),('Chrome/','Chrome'),('FxiOS','Firefox'),('Firefox/','Firefox'),('Safari/','Safari')] if token in agent), 'Unknown')
    return os, browser

class SessionMetadata:
    def __init__(self, get_response):
        self.get_response = get_response
    def __call__(self, request):
        if request.user.is_authenticated:
            now = timezone.now().isoformat()
            os, browser = device_labels(request.META.get('HTTP_USER_AGENT',''))
            request.session['qa_metadata'] = {'ip': client_ip(request), 'os': os, 'browser': browser, 'last_seen': now, 'first_seen': request.session.get('qa_metadata',{}).get('first_seen',now)}
        return self.get_response(request)
