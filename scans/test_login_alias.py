from django.contrib.auth import authenticate, get_user_model
from django.db import IntegrityError, transaction
from django.test import TestCase, RequestFactory
from axes.models import AccessAttempt
from quantumweb.authentication import resolve


class LoginAliasTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user(
            username="alias-user", email="Alias@example.com", password="test-password-123")
        self.factory = RequestFactory()

    def login(self, identifier, password="test-password-123"):
        return authenticate(self.factory.post("/account/login/"), username=identifier, password=password)

    def test_username_and_email(self):
        for identifier in ("alias-user", "alias@example.com", "ALIAS@EXAMPLE.COM"):
            self.assertEqual(self.login(identifier), self.user)

    def test_inactive(self):
        self.user.is_active = False
        self.user.save()
        self.assertIsNone(self.login("alias@example.com"))

    def test_duplicate_email(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            get_user_model().objects.create_user(username="other", email="ALIAS@example.com")

    def test_collision(self):
        get_user_model().objects.create_user(username="alias@example.com")
        self.assertIsNone(resolve("alias@example.com"))

    def test_shared_lockout(self):
        for identifier in ("alias-user", "alias@example.com", "ALIAS@example.com", "alias-user", "alias@example.com"):
            self.assertIsNone(self.login(identifier, "wrong"))
        self.assertEqual(AccessAttempt.objects.filter(username="alias-user").count(), 1)
        self.assertIsNone(self.login("alias-user"))
        self.assertIsNone(self.login("ALIAS@example.com"))

    def test_email_login_requires_otp(self):
        from django_otp.plugins.otp_totp.models import TOTPDevice
        from django_otp.oath import totp
        from django.urls import reverse
        self.user.is_staff = True
        self.user.is_superuser = True
        self.user.save()
        device = TOTPDevice.objects.create(user=self.user, name="default", confirmed=True)
        url = reverse("two_factor:login")
        response = self.client.get(url)
        prefix = response.context["wizard"]["management_form"].prefix
        response = self.client.post(url, {
            prefix + "-current_step": "auth",
            "auth-username": "ALIAS@example.com",
            "auth-password": "test-password-123",
        })
        self.assertEqual(response.context["wizard"]["steps"].current, "token")
        self.assertNotIn("_auth_user_id", self.client.session)
        token = str(totp(device.bin_key, step=device.step, t0=device.t0,
                         digits=device.digits, drift=device.drift)).zfill(device.digits)
        response = self.client.post(url, {
            prefix + "-current_step": "token", "token-otp_token": token,
        })
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.session["_auth_user_id"], str(self.user.pk))
        self.assertIn("otp_device_id", self.client.session)
