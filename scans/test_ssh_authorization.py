"""SSH host key authorization binding ve worker known_hosts testleri."""
import json, os, stat, subprocess
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
from django.test import TestCase, override_settings
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.utils import timezone
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from .models import Asset, Authorization, Job
from .targets import target_config
from .testing import TEST_POLICY_PATH
from .tasks import execute_job
from sshkeys import canonical_host_key

def new_key():
    return ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH,PublicFormat.OpenSSH).decode()

@override_settings(QA_ACTIVE_SCANNER=True, QA_SCANNER_WORKER=True, QA_NETWORK_POLICY=TEST_POLICY_PATH)
class SSHAuthorizationTests(TestCase):
    def setUp(self):
        self.user=get_user_model().objects.create_user(username='ssh-operator')
        self.key=new_key()
        # Kullanıcı yorumlu ve boşluklu bir satır girer; kanonik biçim saklanmalı
        self.asset=Asset.objects.create(name='ssh fixture',scope='remote',enabled=True,target_ip='9.9.9.10',protocol='ssh',port=2222,ssh_host_key='  '+self.key+' admin@host ')
        self.auth=Authorization.objects.create(asset=self.asset,mode='ssh',approved_by=self.user,reference='fixture only',valid_until=timezone.now()+timedelta(hours=1),target_snapshot=target_config(self.asset))

    def job(self):
        return Job.objects.create(mode='ssh',authorization=self.auth,requested_by=self.user,authorization_snapshot=self.auth.snapshot())

    def test_snapshot_contains_canonical_key_and_fingerprint(self):
        snap=self.auth.target_snapshot
        expected=canonical_host_key(self.key)
        self.assertEqual(snap['ssh_host_key'],self.key)
        self.assertEqual(snap['ssh_host_key_sha256'],expected.fingerprint)
        self.assertTrue(self.auth.permits('ssh'))

    def test_key_change_invalidates_authorization(self):
        self.asset.ssh_host_key=new_key(); self.asset.save()
        self.assertFalse(self.auth.permits('ssh'))

    def test_same_key_different_comment_keeps_authorization(self):
        self.asset.ssh_host_key=self.key+' other-comment'; self.asset.save()
        self.assertTrue(self.auth.permits('ssh'))

    def test_legacy_snapshot_is_not_silently_trusted(self):
        # 0.18.1 öncesi snapshot: ham anahtar, parmak izi yok -> yeniden onay gerekir
        self.auth.target_snapshot={'ip':'9.9.9.10','port':2222,'protocol':'ssh','server_name':'','ssh_host_key':self.asset.ssh_host_key}
        self.auth.save()
        self.assertFalse(self.auth.permits('ssh'))

    def test_invalid_keys_rejected_by_target_config(self):
        for value in ('', 'ssh-dss AAAA', self.key+'\n@revoked * '+self.key, '@cert-authority * '+self.key, self.key+'\x00'):
            with self.subTest(value=repr(value)[:30]), self.assertRaises(ValidationError):
                target_config(Asset(target_ip='9.9.9.10',protocol='ssh',port=22,ssh_host_key=value))

    def test_tls_snapshot_ignores_ssh_key_field(self):
        asset=Asset(target_ip='9.9.9.10',protocol='tls',port=443,ssh_host_key='garbage')
        self.assertEqual((target_config(asset)['ssh_host_key'],target_config(asset)['ssh_host_key_sha256']),('',''))

    def test_form_stores_canonical_key(self):
        from .workspace import AssetForm
        form=AssetForm(data={'name':'f','scope':'remote','authorization_note':'n','enabled':True,'target_ip':'9.9.9.11','protocol':'ssh','port':22,'server_name':'','ssh_host_key':' '+self.key+' comment '})
        self.assertTrue(form.is_valid(),form.errors)
        self.assertEqual(form.save().ssh_host_key,self.key)

    def capture_run(self,result=None,error=None):
        seen={}
        def fake_run(args,**kwargs):
            path=args[args.index('--known-hosts')+1]
            seen.update(args=args,path=path,content=Path(path).read_text(),file_mode=stat.S_IMODE(os.stat(path).st_mode),dir_mode=stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode))
            if error: raise error
            return result
        return seen,fake_run

    @patch('scans.tasks.record_scan')
    @patch('scans.tasks.record_methods')
    @patch('scans.tasks.assess',return_value={})
    def test_worker_writes_only_canonical_key(self,*_):
        report=subprocess.CompletedProcess([],0,json.dumps({'version':'0.2.0','mode':'ssh','result':{}}),'')
        seen,fake=self.capture_run(result=report)
        job=self.job()
        with patch('scans.tasks.subprocess.run',side_effect=fake):
            execute_job(job.pk)
        job.refresh_from_db()
        self.assertEqual(job.status,'completed',job.error)
        self.assertEqual(seen['content'],f"[9.9.9.10]:2222 {self.key}\n")
        self.assertNotIn('admin@host',seen['content'])
        self.assertEqual((seen['file_mode'],seen['dir_mode']),(0o600,0o700))
        self.assertFalse(os.path.exists(os.path.dirname(seen['path'])))
        self.assertEqual(seen['args'][seen['args'].index('--target')+1],'9.9.9.10')

    def test_worker_cleans_up_on_failure_and_timeout(self):
        for error in (subprocess.CalledProcessError(255,['ssh']),subprocess.TimeoutExpired(['ssh'],150)):
            with self.subTest(error=type(error).__name__):
                seen,fake=self.capture_run(error=error)
                job=self.job()
                with patch('scans.tasks.subprocess.run',side_effect=fake):
                    execute_job(job.pk)
                job.refresh_from_db()
                self.assertEqual(job.status,'failed')
                self.assertFalse(os.path.exists(os.path.dirname(seen['path'])))

    def test_worker_rejects_key_changed_after_job_creation(self):
        job=self.job()
        self.asset.ssh_host_key=new_key(); self.asset.save()
        with patch('scans.tasks.subprocess.run') as run:
            execute_job(job.pk)
        job.refresh_from_db()
        self.assertEqual(job.status,'failed')
        run.assert_not_called()

    def test_worker_rejects_non_canonical_snapshot(self):
        # Savunma derinliği: snapshot ve asset doğrulaması tutarlı görünse bile worker
        # anahtarı yeniden kanonikleştirir ve parmak izini karşılaştırır
        forged={**self.auth.target_snapshot,'ssh_host_key_sha256':'SHA256:forged'}
        job=self.job()
        Job.objects.filter(pk=job.pk).update(authorization_snapshot={**job.authorization_snapshot,'target':forged})
        Authorization.objects.filter(pk=self.auth.pk).update(target_snapshot=forged)
        with patch.object(Authorization,'review',return_value=(True,'')), \
             patch('scans.tasks.target_config',return_value=forged), \
             patch('scans.tasks.subprocess.run') as run:
            execute_job(job.pk)
        job.refresh_from_db()
        self.assertEqual(job.status,'failed')
        self.assertTrue(job.error.startswith('PermissionError: Host key snapshot'),job.error)
        run.assert_not_called()

    def test_scanner_ssh_options(self):
        from scanner import ssh_args
        args=ssh_args('9.9.9.10',2222,'/tmp/kh')
        for option in ('-F','-oStrictHostKeyChecking=yes','-oGlobalKnownHostsFile=/dev/null','-oUpdateHostKeys=no','-oIdentityAgent=none','-oIdentityFile=none','-oPasswordAuthentication=no','-oPubkeyAuthentication=no','-oKbdInteractiveAuthentication=no','-oPreferredAuthentications=none','-oUserKnownHostsFile=/tmp/kh','-oControlPath=none'):
            self.assertIn(option,args)
        self.assertEqual(args[args.index('-F')+1],'/dev/null')
        self.assertEqual(args[-2:],['--','qa-probe@9.9.9.10'])
