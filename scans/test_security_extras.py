from django.test import TestCase, RequestFactory
from scans.session_metadata import device_labels
from scans.security_events import SecurityEvent
from scans.security_views import filtered_events

class SecurityExtrasTests(TestCase):
    def test_device_labels(self):
        self.assertEqual(device_labels('Macintosh Chrome/123 Safari/537'), ('macOS','Chrome'))
        self.assertEqual(device_labels('Windows Chrome/123 Edg/123'), ('Windows','Edge'))
        self.assertEqual(device_labels('Android Chrome/123'), ('Android','Chrome'))
    def test_filters(self):
        SecurityEvent.objects.create(actor='alpha',event='login')
        SecurityEvent.objects.create(actor='beta',event='logout')
        self.assertEqual(filtered_events(RequestFactory().get('/', {'actor':'alpha','event':'login'})).count(),1)
