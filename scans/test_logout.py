from django.contrib.auth import get_user_model
from django.test import Client, TestCase

class LogoutTests(TestCase):
    def test_logout_requires_post_and_csrf(self):
        user = get_user_model().objects.create_user(username='logout-test', is_staff=True)
        client = Client(enforce_csrf_checks=True)
        client.force_login(user)
        self.assertEqual(client.get('/logout/').status_code, 405)
        self.assertEqual(client.post('/logout/').status_code, 403)
        page = client.get('/')
        self.assertContains(page, 'Log out')
        token = client.cookies['csrftoken'].value
        response = client.post('/logout/', {'csrfmiddlewaretoken': token})
        self.assertRedirects(response, '/admin/login/', fetch_redirect_response=False)
        self.assertNotIn('_auth_user_id', client.session)
        self.assertEqual(client.get('/').status_code, 302)
