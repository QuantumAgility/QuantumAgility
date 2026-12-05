from datetime import timedelta
from django.test import TestCase, override_settings
from django.contrib.auth import get_user_model
from django.utils import timezone
from django.core.exceptions import ValidationError
from .models import Asset, Authorization
from .targets import target_config

@override_settings(QA_ACTIVE_SCANNER=True)
class TargetTests(TestCase):
    def test_target_binding(self):
        asset=Asset.objects.create(name='fixture',scope='remote',enabled=True,target_ip='192.0.2.10',protocol='tls',port=443,server_name='fixture.example')
        user=get_user_model().objects.create_user(username='fixture-operator')
        auth=Authorization.objects.create(asset=asset,mode='tls',approved_by=user,reference='fixture only',valid_until=timezone.now()+timedelta(hours=1),target_snapshot=target_config(asset))
        self.assertTrue(auth.permits('tls'))
        self.assertFalse(auth.permits('ssh'))
        asset.port=444
        self.assertFalse(auth.permits('tls'))
    def test_reject_link_local(self):
        with self.assertRaises(ValidationError):
            target_config(Asset(target_ip='169.254.169.254',protocol='tls',port=443))
