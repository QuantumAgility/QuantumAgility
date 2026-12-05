from django.db import models
from django.dispatch import receiver
from django.contrib.auth.signals import user_logged_in, user_logged_out, user_login_failed
from two_factor.signals import user_verified
from quantumweb.security import client_ip

class SecurityEvent(models.Model):
    created = models.DateTimeField(auto_now_add=True, db_index=True)
    event = models.CharField(max_length=40)
    actor = models.CharField(max_length=150, blank=True)
    target = models.CharField(max_length=150, blank=True)
    ip = models.GenericIPAddressField(null=True)
    browser = models.CharField(max_length=255, blank=True)

    class Meta:
        ordering = ['-created', '-pk']

def record_event(event, request=None, user=None, target='', actor=''):
    return SecurityEvent.objects.create(event=event, actor=(user.get_username() if user else actor)[:150], target=target[:150], ip=client_ip(request) if request else None, browser=request.META.get('HTTP_USER_AGENT', '')[:255] if request else '')

@receiver(user_logged_in, dispatch_uid='qa.security.login')
def login_event(sender, request, user, **kwargs):
    record_event('login', request, user)

@receiver(user_logged_out, dispatch_uid='qa.security.logout')
def logout_event(sender, request, user, **kwargs):
    if user and user.is_authenticated:
        record_event('logout', request, user)

@receiver(user_login_failed, dispatch_uid='qa.security.failed')
def failed_event(sender, credentials, request=None, **kwargs):
    record_event('password_failed', request, actor=str(credentials.get('username', '')))

@receiver(user_verified, dispatch_uid='qa.security.verified')
def verified_event(sender, request, user, **kwargs):
    record_event('otp_verified', request, user)

from django_otp.forms import otp_verification_failed

@receiver(otp_verification_failed, dispatch_uid='qa.security.otp_failed')
def otp_failed_event(sender, user, **kwargs):
    record_event('otp_failed', user=user)
