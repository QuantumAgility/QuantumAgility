from django.test import TestCase, Client
from django.contrib.auth import get_user_model
from django.contrib.sessions.models import Session
from django.urls import reverse
from scans.security_views import authenticated_sessions, session_reference

class SessionManagementTests(TestCase):
    def test_anonymous_and_staff_access(self):
        self.assertEqual(self.client.get(reverse('active_sessions')).status_code, 302)
        user = get_user_model().objects.create_user(username='session-test-staff', is_staff=True)
        self.client.force_login(user)
        self.assertEqual(self.client.get(reverse('active_sessions')).status_code, 403)
        self.assertEqual(self.client.post(reverse('terminate_session'), {'reference': '0'*64}).status_code, 403)

    def test_session_inventory_and_reference(self):
        user = get_user_model().objects.create_user(username='session-test-user')
        self.client.force_login(user)
        key = self.client.session.session_key
        rows = list(authenticated_sessions())
        self.assertEqual([(s.session_key, u.pk) for s,u in rows], [(key,user.pk)])
        self.assertNotEqual(session_reference(key), key)
        self.assertEqual(len(session_reference(key)), 64)
        user.is_active = False
        user.save()
        self.assertEqual(list(authenticated_sessions()), [])
