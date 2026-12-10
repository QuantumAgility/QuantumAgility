"""Ağ politikası, private network onayı, eski snapshot'lar ve worker yeniden doğrulaması."""
import json, subprocess, tempfile, os
from datetime import timedelta
from io import StringIO
from unittest.mock import patch
from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.utils import timezone
from .models import Asset, Authorization, Job
from .targets import target_config
from .tasks import execute_job
from .testing import GLOBAL_IP, PRIVATE_IP, TEST_POLICY, TEST_POLICY_PATH


def policy_file(test, **changes):
    document={**TEST_POLICY,**changes}
    handle=tempfile.NamedTemporaryFile("w",suffix=".json",delete=False); json.dump(document,handle); handle.close()
    test.addCleanup(os.unlink,handle.name)
    return handle.name


class PolicyFixtures(TestCase):
    """Ortak kurulum ve yardımcılar; test içermez."""
    def setUp(self):
        # Kernel egress izni (root helper) bu testlerde verilmiş kabul edilir; ayrı test: EgressGrantTests
        self.grant=patch('scans.tasks.request_grant',return_value=('n'*32,2**31)); self.grant_mock=self.grant.start(); self.addCleanup(self.grant.stop)
        self.release=patch('scans.tasks.release_grant'); self.release_mock=self.release.start(); self.addCleanup(self.release.stop)
        User=get_user_model()
        self.superuser=User.objects.create_user(username='root-approver',is_staff=True,is_superuser=True)
        self.staff=User.objects.create_user(username='staff-operator',is_staff=True)

    def asset(self,ip,name=None,port=443,protocol='tls'):
        return Asset.objects.create(name=name or f'asset-{ip}-{port}',scope='remote',enabled=True,target_ip=ip,protocol=protocol,port=port)

    def authorize(self,asset,hours=2):
        return Authorization.objects.create(asset=asset,mode=asset.protocol,approved_by=self.superuser,reference='synthetic test',
                                            valid_until=timezone.now()+timedelta(hours=hours),target_snapshot=target_config(asset))

    def approve(self,auth,hours=1,user=None):
        auth.approve_private(user or self.superuser,'internal TLS inventory, ticket SYN-1',timezone.now()+timedelta(hours=hours))
        auth.refresh_from_db()

    def otp_login(self,user):
        # Superuser sayfaları OTP doğrulanmış oturum gerektirir (AdminOTPRequired)
        from django_otp import DEVICE_ID_SESSION_KEY
        from django_otp.plugins.otp_totp.models import TOTPDevice
        device=TOTPDevice.objects.create(user=user,name='test',confirmed=True)
        self.client.force_login(user)
        session=self.client.session; session[DEVICE_ID_SESSION_KEY]=device.persistent_id; session.save()

    def run_job(self,auth,result=None):
        job=Job.objects.create(mode=auth.mode,authorization=auth,requested_by=self.superuser,authorization_snapshot=auth.snapshot())
        report=result or subprocess.CompletedProcess([],0,json.dumps({'version':'0.2.0','mode':auth.mode,'result':{}}).encode(),b'')
        with patch('scans.tasks.request_probe',return_value=json.loads(report.stdout)) as run, patch('scans.tasks.assess',return_value={}), \
             patch('scans.tasks.record_methods'), patch('scans.tasks.record_scan'):
            execute_job(job.pk)
        job.refresh_from_db()
        return job,run


@override_settings(QA_ACTIVE_SCANNER=True, QA_SCANNER_WORKER=True, QA_NETWORK_POLICY=TEST_POLICY_PATH)
class NetworkPolicyIntegrationTests(PolicyFixtures):
    def test_superuser_without_otp_cannot_reach_workspace(self):
        self.client.force_login(self.superuser)
        self.assertNotEqual(self.client.get('/workspace/authorizations/').status_code,200)

    # --- hedef sınıflandırması ----------------------------------------------------
    def test_snapshot_records_address_class(self):
        snapshot=target_config(self.asset(GLOBAL_IP))
        self.assertEqual((snapshot['address_class'],snapshot['snapshot_schema']),('global','qa-target-2'))
        self.assertEqual(target_config(self.asset(PRIVATE_IP))['address_class'],'private')

    def test_forbidden_targets_rejected(self):
        for ip in ('172.30.10.5','100.64.0.1','224.0.0.1','127.0.0.1','169.254.169.254','168.63.129.16','192.0.2.10','192.168.1.1'):
            with self.subTest(ip=ip), self.assertRaises(ValidationError):
                target_config(Asset(target_ip=ip,protocol='tls',port=443))

    def test_missing_or_invalid_policy_fails_closed(self):
        asset=self.asset(GLOBAL_IP); auth=self.authorize(asset)
        for value in ('','/nonexistent/policy.json',policy_file(self,protected_networks=[])):
            with self.subTest(policy=value), override_settings(QA_NETWORK_POLICY=value):
                with self.assertRaisesRegex(ValidationError,'[Nn]etwork policy'):
                    target_config(asset)
                allowed,reason=auth.review()
                self.assertFalse(allowed)
                self.assertIn('policy',reason)

    def test_private_approval_cannot_open_protected_subnet(self):
        path=policy_file(self,private_networks=['172.16.0.0/12'])
        with override_settings(QA_NETWORK_POLICY=path):
            with self.assertRaises(ValidationError):
                target_config(Asset(target_ip='172.30.10.5',protocol='tls',port=443))
            self.assertEqual(target_config(Asset(target_ip='172.31.0.5',protocol='tls',port=443))['address_class'],'private')

    # --- private onayı ------------------------------------------------------------
    def test_private_asset_alone_grants_nothing(self):
        auth=self.authorize(self.asset(PRIVATE_IP))
        self.assertEqual(auth.review(),(False,'private network approval missing'))
        self.approve(auth)
        self.assertEqual(auth.review(),(True,''))
        snap=auth.snapshot()['private_network']
        self.assertTrue(snap['approved'])
        from .targets import snapshot_digest
        self.assertEqual((snap['approved_by_id'],snap['target_sha256']),(self.superuser.pk,snapshot_digest(auth.target_snapshot)))

    def test_private_approval_rules(self):
        auth=self.authorize(self.asset(PRIVATE_IP),hours=2)
        with self.assertRaises(PermissionError):
            self.approve(auth,user=self.staff)
        for justification,valid_until in (('  ',timezone.now()+timedelta(hours=1)),('x',timezone.now()-timedelta(minutes=1)),('x',timezone.now()+timedelta(hours=3))):
            with self.subTest(justification=justification,valid_until=valid_until), self.assertRaises(ValueError):
                auth.approve_private(self.superuser,justification,valid_until)
        with self.assertRaises(ValueError):
            self.approve(self.authorize(self.asset(GLOBAL_IP)))

    def test_private_approval_expiry_revocation_and_demotion(self):
        auth=self.authorize(self.asset(PRIVATE_IP)); self.approve(auth)
        Authorization.objects.filter(pk=auth.pk).update(private_network_valid_until=timezone.now()-timedelta(seconds=1))
        auth.refresh_from_db(); self.assertEqual(auth.review(),(False,'private network approval expired'))
        self.approve(auth); auth.private_network_revoked=True; auth.save()
        self.assertEqual(auth.review(),(False,'private network approval revoked'))
        self.approve(auth); self.superuser.is_superuser=False; self.superuser.save()
        auth.refresh_from_db(); self.assertFalse(auth.review()[0])

    # --- hedef değişiklikleri ve eski snapshot'lar ------------------------------------
    def test_target_change_invalidates_authorization(self):
        for field,value in (('target_ip','9.9.9.11'),('port',8443),('protocol','ssh')):
            asset=self.asset(GLOBAL_IP,name=f'change-{field}'); auth=self.authorize(asset)
            setattr(asset,field,value); asset.save()
            with self.subTest(field=field):
                allowed,reason=auth.review()
                self.assertFalse(allowed); self.assertTrue(reason)

    def test_global_to_private_reclassification(self):
        asset=self.asset(GLOBAL_IP); auth=self.authorize(asset)
        asset.target_ip=PRIVATE_IP; asset.save()
        self.assertFalse(auth.review()[0])

    def test_legacy_tls_snapshot_requires_reauthorization(self):
        asset=self.asset(GLOBAL_IP); auth=self.authorize(asset)
        auth.target_snapshot={'ip':GLOBAL_IP,'port':443,'protocol':'tls','server_name':'','ssh_host_key':''}; auth.save()
        allowed,reason=auth.review()
        self.assertFalse(allowed); self.assertIn('legacy target snapshot',reason)

    def test_sni_normalization_change_is_explained(self):
        asset=self.asset(GLOBAL_IP); asset.server_name='fixture.example'; asset.save(); auth=self.authorize(asset)
        auth.target_snapshot={**auth.target_snapshot,'server_name':'Fixture.Example'}; auth.save()
        self.assertEqual(auth.review(),(False,'server name normalization changed the target; create a new authorization'))

    # --- worker ------------------------------------------------------------------
    def test_worker_global_target_args(self):
        auth=self.authorize(self.asset(GLOBAL_IP))
        job,run=self.run_job(auth)
        self.assertEqual(job.status,'completed',job.error)
        args=run.call_args.args[0]
        self.assertEqual(args['ip'],GLOBAL_IP)
        self.assertEqual(args['port'],443)
        self.assertEqual(args['policy_sha256'],__import__('netpolicy').load_policy(TEST_POLICY_PATH).sha256)
        self.assertFalse(args['allow_private'])

    def test_worker_private_requires_approval(self):
        auth=self.authorize(self.asset(PRIVATE_IP))
        job,run=self.run_job(auth)
        self.assertEqual(job.status,'failed'); self.assertIn('private network approval missing',job.error)
        run.assert_not_called()
        self.approve(auth)
        job,run=self.run_job(auth)
        self.assertEqual(job.status,'completed',job.error)
        self.assertTrue(run.call_args.args[0]['allow_private'])

    def test_revoked_private_approval_blocks_queued_job(self):
        auth=self.authorize(self.asset(PRIVATE_IP)); self.approve(auth)
        job=Job.objects.create(mode='tls',authorization=auth,requested_by=self.superuser,authorization_snapshot=auth.snapshot())
        auth.private_network_revoked=True; auth.save()
        with patch('scans.tasks.request_probe') as run:
            execute_job(job.pk)
        job.refresh_from_db()
        self.assertEqual(job.status,'failed'); self.assertIn('revoked',job.error); run.assert_not_called()

    def test_old_job_cannot_bypass_new_policy(self):
        auth=self.authorize(self.asset(GLOBAL_IP))
        job=Job.objects.create(mode='tls',authorization=auth,requested_by=self.superuser,authorization_snapshot=auth.snapshot())
        stricter=policy_file(self,protected_networks=[*TEST_POLICY['protected_networks'],{'network':'9.9.9.0/24','label':'newly protected'}])
        with override_settings(QA_NETWORK_POLICY=stricter), patch('scans.tasks.request_probe') as run:
            execute_job(job.pk)
        job.refresh_from_db()
        self.assertEqual(job.status,'failed'); self.assertIn('protected',job.error); run.assert_not_called()

    def test_worker_fails_closed_without_policy(self):
        auth=self.authorize(self.asset(GLOBAL_IP))
        job=Job.objects.create(mode='tls',authorization=auth,requested_by=self.superuser,authorization_snapshot=auth.snapshot())
        with override_settings(QA_NETWORK_POLICY=''), patch('scans.tasks.request_probe') as run:
            execute_job(job.pk)
        job.refresh_from_db()
        self.assertEqual(job.status,'failed'); run.assert_not_called()

    def test_worker_rechecks_expiry_and_revocation(self):
        for change in ({'revoked':True},{'valid_until':timezone.now()-timedelta(seconds=1)}):
            auth=self.authorize(self.asset(GLOBAL_IP,name=f'exp-{list(change)[0]}'))
            job=Job.objects.create(mode='tls',authorization=auth,requested_by=self.superuser,authorization_snapshot=auth.snapshot())
            Authorization.objects.filter(pk=auth.pk).update(**change)
            with self.subTest(change=list(change)), patch('scans.tasks.request_probe') as run:
                execute_job(job.pk)
                job.refresh_from_db()
                self.assertEqual(job.status,'failed'); run.assert_not_called()

    def test_legacy_job_snapshot_rejected(self):
        auth=self.authorize(self.asset(GLOBAL_IP))
        legacy={'ip':GLOBAL_IP,'port':443,'protocol':'tls','server_name':'','ssh_host_key':''}
        Authorization.objects.filter(pk=auth.pk).update(target_snapshot=legacy)
        job=Job.objects.create(mode='tls',authorization=auth,requested_by=self.superuser,authorization_snapshot={'target':legacy})
        with patch('scans.tasks.request_probe') as run:
            execute_job(job.pk)
        job.refresh_from_db()
        self.assertTrue(job.error.startswith('ReauthorizationRequired: legacy target snapshot'),job.error)
        run.assert_not_called()

    # --- arayüz ve yönetim komutu ----------------------------------------------------
    def test_ui_shows_reauthorization_reason_and_private_approval(self):
        legacy=self.authorize(self.asset(GLOBAL_IP))
        Authorization.objects.filter(pk=legacy.pk).update(target_snapshot={'ip':GLOBAL_IP,'port':443,'protocol':'tls','server_name':'','ssh_host_key':''})
        private=self.authorize(self.asset(PRIVATE_IP))
        self.otp_login(self.superuser)
        response=self.client.get('/workspace/authorizations/')
        self.assertEqual(response.status_code,200)
        page=response.content.decode()
        self.assertIn('Requires reauthorization',page)
        self.assertIn('legacy target snapshot',page)
        self.assertIn('private network approval missing',page)
        self.assertIn('Approve private network',page)
        response=self.client.post('/workspace/authorizations/',{'approve_private':private.pk,'justification':'SYN-2','valid_until':(timezone.localtime()+timedelta(hours=1)).strftime('%Y-%m-%dT%H:%M')})
        self.assertEqual(response.status_code,302)
        private.refresh_from_db(); self.assertTrue(private.review()[0])

    def test_non_superuser_cannot_approve_private(self):
        private=self.authorize(self.asset(PRIVATE_IP))
        self.client.force_login(self.staff)
        response=self.client.post('/workspace/authorizations/',{'approve_private':private.pk,'justification':'x','valid_until':'2099-01-01T00:00'})
        self.assertIn(response.status_code,(302,403))
        private.refresh_from_db(); self.assertIsNone(private.private_network_approved_by)

    def test_review_command_is_idempotent_and_grants_nothing(self):
        ok=self.authorize(self.asset(GLOBAL_IP)); private=self.authorize(self.asset(PRIVATE_IP))
        out=StringIO(); call_command('review_authorizations','--dry-run',stdout=out)
        self.assertIn('would update 1',out.getvalue())
        private.refresh_from_db(); self.assertFalse(private.requires_reauthorization)
        call_command('review_authorizations',stdout=StringIO())
        out=StringIO(); call_command('review_authorizations',stdout=out)
        self.assertIn('updated 0',out.getvalue())
        private.refresh_from_db(); ok.refresh_from_db()
        self.assertEqual((private.requires_reauthorization,private.reauthorization_reason),(True,'private network approval missing'))
        self.assertFalse(ok.requires_reauthorization)
        self.assertIsNone(private.private_network_approved_by)


@override_settings(QA_ACTIVE_SCANNER=True, QA_SCANNER_WORKER=True, QA_NETWORK_POLICY=TEST_POLICY_PATH)
class NetworkAuthorizationRefinementTests(PolicyFixtures):
    """6d: hedef özetine bağlı private onayı, süre sınırı, bozuk snapshot ve politika özeti."""

    def test_private_approval_bound_to_full_target_digest(self):
        from .targets import snapshot_digest
        auth=self.authorize(self.asset(PRIVATE_IP)); self.approve(auth)
        variants={'server_name':'fixture.example','protocol':'ssh','ssh_host_key_sha256':'SHA256:'+'A'*43,'snapshot_schema':'qa-target-3'}
        for field,value in variants.items():
            with self.subTest(field=field):
                changed={**auth.target_snapshot,field:value}
                probe=Authorization(pk=auth.pk,asset=auth.asset,mode=auth.mode,approved_by=auth.approved_by,reference=auth.reference,valid_until=auth.valid_until,target_snapshot=changed,
                                    private_network_approved_by=auth.private_network_approved_by,private_network_justification=auth.private_network_justification,
                                    private_network_approved_at=auth.private_network_approved_at,private_network_valid_until=auth.private_network_valid_until,
                                    private_network_target_sha256=auth.private_network_target_sha256)
                self.assertNotEqual(snapshot_digest(changed),auth.private_network_target_sha256)
                self.assertFalse(probe.private_approval_status()[0])
        self.assertEqual(auth.private_approval_status(),(True,''))

    def test_new_snapshot_for_same_ip_port_needs_new_approval(self):
        asset=self.asset(PRIVATE_IP); auth=self.authorize(asset); self.approve(auth)
        asset.server_name='fixture.example'; asset.save()
        Authorization.objects.filter(pk=auth.pk).update(target_snapshot=target_config(asset))
        auth.refresh_from_db()
        self.assertEqual(auth.review(),(False,'private network approval bound to a different target'))

    def test_approval_cannot_outlive_shortened_authorization(self):
        auth=self.authorize(self.asset(PRIVATE_IP),hours=3); self.approve(auth,hours=2)
        Authorization.objects.filter(pk=auth.pk).update(valid_until=timezone.now()+timedelta(hours=1))
        auth.refresh_from_db()
        self.assertEqual(auth.review(),(False,'private network approval outlives the authorization'))

    def test_malformed_snapshots_rejected(self):
        auth=self.authorize(self.asset(GLOBAL_IP))
        good=dict(auth.target_snapshot)
        bad=[[],'x',{},{**good,'port':'443'},{**good,'port':True},{**good,'address_class':'internal'},{**good,'extra':1},{k:v for k,v in good.items() if k!='ip'},{**good,'ip':['9.9.9.9']}]
        for snapshot in bad:
            Authorization.objects.filter(pk=auth.pk).update(target_snapshot=snapshot)
            auth.refresh_from_db()
            with self.subTest(snapshot=str(snapshot)[:50]):
                allowed,reason=auth.review()
                self.assertFalse(allowed)
                self.assertTrue(reason)
                self.assertFalse(auth.private_approval_status()[0])
                with self.assertRaises(ValueError):
                    auth.approve_private(self.superuser,'x',timezone.now()+timedelta(minutes=30))

    def test_legacy_reason_reported_before_disabled_scanner(self):
        # Scanner kapalıyken de eski snapshot nedeni korunur (review_authorizations migration nedenini ezmez)
        auth=self.authorize(self.asset(GLOBAL_IP))
        Authorization.objects.filter(pk=auth.pk).update(target_snapshot={'ip':GLOBAL_IP,'port':443,'protocol':'tls','server_name':'','ssh_host_key':''})
        auth.refresh_from_db()
        with override_settings(QA_ACTIVE_SCANNER=False):
            self.assertIn('legacy target snapshot',auth.review()[1])
            current=self.authorize(self.asset(GLOBAL_IP,name='current'))
            self.assertEqual(current.review(),(False,'active scanner disabled'))

    def test_policy_digest_recorded_in_job_and_evidence(self):
        from netpolicy import load_policy
        expected=load_policy(TEST_POLICY_PATH).sha256
        auth=self.authorize(self.asset(GLOBAL_IP))
        job=Job.objects.create(mode='tls',authorization=auth,requested_by=self.superuser,authorization_snapshot=auth.snapshot())
        report=subprocess.CompletedProcess([],0,json.dumps({'version':'0.2.0','mode':'tls','result':{}}).encode(),b'')
        with patch('scans.tasks.request_probe',return_value=json.loads(report.stdout)) as run, patch('scans.tasks.assess',return_value={}), \
             patch('scans.tasks.record_methods'), patch('scans.tasks.record_scan') as record:
            execute_job(job.pk)
        job.refresh_from_db(); self.assertEqual(job.status,'completed',job.error)
        recorded=record.call_args.kwargs['authorization_snapshot']['network_policy']
        self.assertEqual((recorded['sha256'],recorded['schema']),(expected,'qa-network-policy-1'))
        self.assertEqual((recorded['enforcement'],recorded['kernel_enforcement']),('application','not_verified'))
        args=run.call_args.args[0]
        self.assertEqual(args['policy_sha256'],expected)
        observed=job.scan.evidence["kernel_egress"]
        self.assertEqual(observed["operation_id"],args["job_id"])
        self.assertEqual((observed["ip"],observed["port"]),(GLOBAL_IP,443))
        self.assertEqual((observed["grant"],observed["release"]),("acknowledged","acknowledged"))

        self.assertEqual(job.authorization_snapshot['network_policy']['sha256'],expected)

    def test_policy_change_between_queue_and_execution_fails_closed(self):
        auth=self.authorize(self.asset(GLOBAL_IP))
        job=Job.objects.create(mode='tls',authorization=auth,requested_by=self.superuser,authorization_snapshot=auth.snapshot())
        # Hedefi etkilemeyen ama dosyayı değiştiren bir politika güncellemesi
        changed=policy_file(self,comment='edited after job was queued')
        with override_settings(QA_NETWORK_POLICY=changed), patch('scans.tasks.request_probe') as run:
            execute_job(job.pk)
        job.refresh_from_db()
        self.assertEqual(job.error,'ReauthorizationRequired: network policy changed since the job was queued')
        run.assert_not_called()

    def test_launch_without_policy_is_rejected(self):
        auth=self.authorize(self.asset(GLOBAL_IP))
        self.otp_login(self.superuser)
        with override_settings(QA_NETWORK_POLICY=''):
            response=self.client.post('/jobs/launch/',{'mode':'tls','authorization':auth.pk})
        self.assertEqual(response.status_code,400)
        self.assertFalse(Job.objects.exists())


@override_settings(QA_ACTIVE_SCANNER=True, QA_SCANNER_WORKER=True, QA_NETWORK_POLICY=TEST_POLICY_PATH)
class EgressGrantTests(PolicyFixtures):
    """Worker kernel izni olmadan probe'a gitmez; izin her durumda erken kapatılır."""

    def test_denied_grant_fails_job_without_probe(self):
        from egress_client import EgressDenied
        auth=self.authorize(self.asset(GLOBAL_IP))
        job=Job.objects.create(mode='tls',authorization=auth,requested_by=self.superuser,authorization_snapshot=auth.snapshot())
        self.grant_mock.side_effect=EgressDenied('not_approved')
        with patch('scans.tasks.request_probe') as run:
            execute_job(job.pk)
        job.refresh_from_db()
        self.assertEqual(job.status,'failed'); self.assertIn('not_approved',job.error); run.assert_not_called()
        self.release_mock.assert_not_called()

    def test_grant_requested_for_exact_target_and_released_after_probe_error(self):
        auth=self.authorize(self.asset(GLOBAL_IP))
        job=Job.objects.create(mode='tls',authorization=auth,requested_by=self.superuser,authorization_snapshot=auth.snapshot())
        with patch('scans.tasks.request_probe',side_effect=TimeoutError) as run:
            execute_job(job.pk)
        job.refresh_from_db()
        self.assertEqual(job.status,'orphaned')
        operation_id=run.call_args.args[0]["job_id"]
        self.assertTrue(1 <= operation_id <= 2**63-1)
        self.grant_mock.assert_called_once_with(operation_id,GLOBAL_IP,443,timeout=15)
        self.release_mock.assert_called_once()
        self.assertEqual(self.release_mock.call_args.args,(operation_id,GLOBAL_IP,443,'n'*32))
        run.assert_called_once()
