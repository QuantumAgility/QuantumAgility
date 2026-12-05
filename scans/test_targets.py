from datetime import timedelta
from django.test import TestCase, override_settings
from django.contrib.auth import get_user_model
from django.utils import timezone
from django.core.exceptions import ValidationError
from .models import Asset, Authorization
from .targets import target_config
from .testing import TEST_POLICY_PATH

@override_settings(QA_ACTIVE_SCANNER=True, QA_NETWORK_POLICY=TEST_POLICY_PATH)
class TargetTests(TestCase):
    def test_target_binding(self):
        asset=Asset.objects.create(name='fixture',scope='remote',enabled=True,target_ip='9.9.9.9',protocol='tls',port=443,server_name='fixture.example')
        user=get_user_model().objects.create_user(username='fixture-operator')
        auth=Authorization.objects.create(asset=asset,mode='tls',approved_by=user,reference='fixture only',valid_until=timezone.now()+timedelta(hours=1),target_snapshot=target_config(asset))
        self.assertTrue(auth.permits('tls'))
        self.assertFalse(auth.permits('ssh'))
        asset.port=444
        self.assertFalse(auth.permits('tls'))
    def test_reject_link_local(self):
        with self.assertRaises(ValidationError):
            target_config(Asset(target_ip='169.254.169.254',protocol='tls',port=443))

@override_settings(QA_ACTIVE_SCANNER=True, QA_NETWORK_POLICY=TEST_POLICY_PATH)
class ServerNameTargetTests(TestCase):
    def asset(self,name):
        return Asset(target_ip='9.9.9.9',protocol='tls',port=443,server_name=name)
    def test_normalized_snapshot(self):
        self.assertEqual(target_config(self.asset('Fixture.EXAMPLE'))['server_name'],'fixture.example')
        self.assertEqual(target_config(self.asset(''))['server_name'],'')
    def test_invalid_server_names(self):
        for name in ('9.9.9.9','::1','-proxy','a..b','a'*64+'.example','x\n','exa mple'):
            with self.subTest(name=repr(name)), self.assertRaises(ValidationError):
                target_config(self.asset(name))
    def test_form_stores_normalized_name(self):
        from .workspace import AssetForm
        form=AssetForm(data={'name':'f','scope':'remote','authorization_note':'n','enabled':True,'target_ip':'9.9.9.9','protocol':'tls','port':443,'server_name':'Fixture.Example','ssh_host_key':''})
        self.assertTrue(form.is_valid(),form.errors)
        self.assertEqual(form.save().server_name,'fixture.example')
        bad=AssetForm(data={'name':'g','scope':'remote','authorization_note':'n','enabled':True,'target_ip':'9.9.9.9','protocol':'tls','port':443,'server_name':'9.9.9.9','ssh_host_key':''})
        self.assertFalse(bad.is_valid())
