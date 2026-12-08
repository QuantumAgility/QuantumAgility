from datetime import timedelta
from unittest.mock import patch
from django.test import TestCase, override_settings
from django.contrib.auth import get_user_model
from django.utils import timezone
from .models import Asset, Authorization, MonitorPlan, MonitorRun, Job
from .monitor_scheduler import tick, collect

class MonitorTests(TestCase):
    def setUp(self):
        self.user=get_user_model().objects.create_superuser("monitor-admin","monitor@example.invalid","test")
        asset=Asset.objects.create(name="fixture",scope="remote",enabled=True)
        self.auth=Authorization.objects.create(asset=asset,mode="tls",approved_by=self.user,reference="test",valid_until=timezone.now()+timedelta(days=1))
        self.plan=MonitorPlan.objects.create(authorization=self.auth,owner=self.user,enabled=True,policy={"schema":"qa-readiness-policy-1","required":["default_hybrid"],"minimum_score":0,"minimum_coverage":0})
    @override_settings(QA_ACTIVE_SCANNER=False)
    def test_disabled(self):
        self.assertEqual(tick(),"scanner disabled")
        self.assertFalse(Job.objects.exists())
    @override_settings(QA_ACTIVE_SCANNER=True)
    @patch("scans.monitor_scheduler.load_policy")
    @patch("scans.monitor_scheduler.publish_remote")
    @patch("scans.authorization.Authorization.permits",return_value=False)
    def test_rejected(self,perm,publish,load):
        self.assertEqual(tick(),"rejected")
        publish.assert_not_called()
        self.plan.refresh_from_db()
        self.assertFalse(self.plan.enabled)
    @override_settings(QA_ACTIVE_SCANNER=True)
    @patch("scans.monitor_scheduler.load_policy")
    @patch("scans.monitor_scheduler.publish_remote")
    @patch("scans.authorization.Authorization.snapshot",return_value={})
    @patch("scans.authorization.Authorization.permits",return_value=True)
    def test_schedule(self,perm,snapshot,publish,load):
        self.assertEqual(tick(),"submitted")
        self.assertEqual(tick(),"busy")
        publish.assert_called_once()
        run=MonitorRun.objects.get()
        Job.objects.filter(pk=run.job_id).update(status="failed")
        collect()
        run.refresh_from_db()
        self.assertTrue(run.processed)
        self.assertEqual(run.result["verdict"],"INCONCLUSIVE")

    @override_settings(QA_ACTIVE_SCANNER=True)
    @patch("scans.monitor_scheduler.publish_remote")
    def test_invalid_policy(self,publish):
        self.plan.policy={}
        self.plan.save()
        self.assertEqual(tick(),"rejected")
        publish.assert_not_called()
    def test_dashboard(self):
        self.assertEqual(self.client.get("/monitoring/").status_code,302)
        self.client.force_login(self.user)
        self.assertEqual(self.client.get("/monitoring/").status_code,302)
        from django_otp import DEVICE_ID_SESSION_KEY
        from django_otp.plugins.otp_totp.models import TOTPDevice
        device=TOTPDevice.objects.create(user=self.user,name="test",confirmed=True)
        session=self.client.session
        session[DEVICE_ID_SESSION_KEY]=device.persistent_id
        session.save()
        self.assertContains(self.client.get("/monitoring/"),"Continuous monitoring")

    @override_settings(QA_ACTIVE_SCANNER=False)
    @patch("scans.management.commands.monitor_loop.close_old_connections")
    def test_loop_once(self,close):
        from django.core.management import call_command
        from io import StringIO
        output=StringIO()
        call_command("monitor_loop",once=True,stdout=output)
        self.assertIn("scanner disabled",output.getvalue())
        self.assertFalse(Job.objects.exists())

    def test_alert_cursor(self):
        from .monitor_notifications import alerts
        job=Job.objects.create(mode="tls",authorization=self.auth,requested_by=self.user)
        run=MonitorRun.objects.create(plan=self.plan,job=job,policy=self.plan.policy)
        self.assertEqual(alerts()["next_cursor"],0)
        run.processed=True
        run.result={"verdict":"FAIL","events":[{"kind":"policy_not_satisfied","detail":"not exported"}]}
        run.save()
        data=alerts()
        self.assertEqual(data["next_cursor"],run.pk)
        self.assertEqual(data["alerts"][0]["events"],[{"kind":"policy_not_satisfied"}])
        self.assertEqual(alerts(run.pk)["alerts"],[])

    def test_completed_observation_pipeline(self):
        from .models import Scan
        from .monitor_notifications import alerts
        for day,group in [(1,"X25519"),(2,"X25519MLKEM768")]:
            report={"version":"0.2.0","mode":"tls","target":"fixture.invalid","port":443,
                    "timestamp":f"2026-12-0{day}T00:00:00+00:00",
                    "result":{"baseline":{"established":True,"negotiated_group":group,"evidence":{"output":"Ciphersuite: TLS_AES_256_GCM_SHA384"}},
                    "verified_hybrid_groups":[group] if day==2 else [],"verified_classical_groups":["X25519"],"certificate":{"trust_verified":False}}}
            scan=Scan.objects.create(mode="tls",target="fixture.invalid",evidence=report)
            job=Job.objects.create(mode="tls",authorization=self.auth,requested_by=self.user,status="completed",scan=scan)
            run=MonitorRun.objects.create(plan=self.plan,job=job,policy=self.plan.policy)
            collect()
            run.refresh_from_db()
            self.assertTrue(run.processed)
            self.assertEqual(run.result["verdict"],"FAIL" if day==1 else "PASS")
        self.assertIn("policy_transition",[e["kind"] for e in run.result["events"]])
        self.assertEqual(len(alerts()["alerts"]),2)
        collect()
        self.assertEqual(len(alerts()["alerts"]),2)
