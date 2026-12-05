from django.test import TestCase
from django.contrib.auth import get_user_model
from django_otp.forms import otp_verification_failed
from scans.security_events import SecurityEvent

class SecurityEventTests(TestCase):
    def test_login_logout_events(self):
        user = get_user_model().objects.create_user(username='audit-test')
        self.client.force_login(user)
        self.client.logout()
        self.assertEqual(set(SecurityEvent.objects.values_list('event', flat=True)), {'login', 'logout'})

    def test_otp_failure_signal(self):
        user = get_user_model().objects.create_user(username='otp-audit-test')
        otp_verification_failed.send(sender=self.__class__, user=user)
        event = SecurityEvent.objects.get(event='otp_failed')
        self.assertEqual(event.actor, 'otp-audit-test')
        self.assertIsNone(event.ip)
