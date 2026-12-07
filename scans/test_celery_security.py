"""Celery güvenliği: serializer, task argümanları, atomik claim, kuyruk ayrımı ve alt süreç ortamı."""
import json, subprocess, threading
from datetime import timedelta
from unittest.mock import patch
from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import connection
from django.test import TestCase, TransactionTestCase, override_settings
from django.utils import timezone
from kombu.exceptions import ContentDisallowed
from kombu.serialization import dumps, loads, prepare_accept_content
from quantumweb.celery import app
from boundedproc import OutputLimitExceeded
from .models import Asset, Authorization, Job
from .targets import target_config
from .tasks import execute_job
from .testing import GLOBAL_IP, TEST_POLICY_PATH

SECRETS=("QA_BROKER_URL","POSTGRES_PASSWORD","DJANGO_SECRET_KEY")
# Celery worker'ın kullandığı biçim: takma adlar MIME tiplerine çevrilir
ACCEPT=prepare_accept_content(app.conf.accept_content)


def report(body=None):
    # run_bounded her zaman bayt döndürür
    data=body if body is not None else json.dumps({"version":"0.2.0","result":{}}).encode()
    return subprocess.CompletedProcess([],0,data.encode() if isinstance(data,str) else data,b"")


class SerializerTests(TestCase):
    def test_json_only_configuration(self):
        conf=app.conf
        self.assertEqual((conf.task_serializer,conf.result_serializer,conf.event_serializer),("json","json","json"))
        self.assertEqual(list(conf.accept_content),["json"])
        self.assertEqual(list(conf.result_accept_content),["json"])
        self.assertEqual(ACCEPT,{"application/json"})
        self.assertEqual(conf.task_default_queue,"celery")
        # Remote-control ve olaylar kapalı: broker yazma yetkisi worker'ı yeniden yönlendiremez
        self.assertFalse(conf.worker_enable_remote_control)
        self.assertFalse(conf.worker_send_task_events)
        self.assertFalse(conf.task_send_sent_event)

    def test_disallowed_content_types_rejected(self):
        # kombu.serialization.dumps -> (content_type, content_encoding, payload)
        content_type,encoding,payload=dumps({"job_id":1},serializer="pickle")
        self.assertEqual(content_type,"application/x-python-serialize")
        with self.assertRaises(ContentDisallowed):
            loads(payload,content_type,encoding,accept=ACCEPT)
        for content_type in ("application/x-python-serialize","application/x-yaml","application/x-msgpack","text/plain"):
            with self.subTest(content_type=content_type), self.assertRaises(ContentDisallowed):
                loads(b"payload",content_type,"binary",accept=ACCEPT)

    def test_raw_content_is_never_deserialized(self):
        # kombu ham veri tiplerini kabul eder ama çözmez; bayt olarak döner, kod çalıştırılmaz
        for content_type in ("application/data","application/text"):
            with self.subTest(content_type=content_type):
                self.assertEqual(loads(b"\x80\x04payload",content_type,"binary",accept=ACCEPT),b"\x80\x04payload")

    def test_json_task_arguments_round_trip(self):
        content_type,encoding,payload=dumps([[42],{}],serializer=app.conf.task_serializer)
        self.assertEqual(content_type,"application/json")
        self.assertEqual(loads(payload,content_type,encoding,accept=ACCEPT),[[42],{}])


@override_settings(QA_CONTAINER_MODE=True,QA_SCANNER_WORKER=False)
class LabTaskTests(TestCase):
    def setUp(self):
        self.user=get_user_model().objects.create_user(username="celery-operator",is_staff=True)
        asset=Asset.objects.create(name="celery lab",scope="lab",enabled=True)
        self.auth=Authorization.objects.create(asset=asset,mode="drill",approved_by=self.user,reference="synthetic",valid_until=timezone.now()+timedelta(hours=1))

    def job(self,status="queued"):
        return Job.objects.create(mode="drill",status=status,authorization=self.auth,requested_by=self.user,authorization_snapshot=self.auth.snapshot())

    def run_job(self,job_id,result=None,**patches):
        with patch("scans.tasks.run_bounded",return_value=result or report()) as run, patch("scans.tasks.record_methods"), patch("scans.tasks.record_scan"):
            execute_job(job_id)
        return run

    def test_invalid_task_ids_rejected(self):
        job=self.job()
        for value in (str(job.pk),float(job.pk),True,None,-1,0,2**63,10**30,[job.pk],{"id":job.pk}):
            with self.subTest(value=value):
                run=self.run_job(value)
                run.assert_not_called()
        job.refresh_from_db(); self.assertEqual(job.status,"queued")

    def test_duplicate_delivery_runs_once(self):
        job=self.job()
        first=self.run_job(job.pk); second=self.run_job(job.pk)
        self.assertEqual((first.call_count,second.call_count),(1,0))
        job.refresh_from_db(); self.assertEqual(job.status,"completed")

    def test_running_or_finished_jobs_not_reclaimed(self):
        for status in ("running","completed","failed"):
            with self.subTest(status=status):
                self.run_job(self.job(status).pk).assert_not_called()

    def test_subprocess_environment_has_no_secrets(self):
        job=self.job()
        with patch.dict("os.environ",{name:"secret-value" for name in SECRETS}):
            run=self.run_job(job.pk)
        env=run.call_args.kwargs["env"]
        self.assertFalse(set(SECRETS)&set(env))
        self.assertNotIn("secret-value",json.dumps(env))
        self.assertTrue(set(env)<={"PATH","LANG","LC_ALL","HOME","QA_SCANNER_WORKER"})
        self.assertEqual(run.call_args.kwargs["max_bytes"],8*1024*1024)

    def test_strict_report_parsing(self):
        for body in ('{"version":"0.2.0","version":"x"}','{"value":NaN}','{"n":1e400}','not json',b'{"version":"\xff"}',b'\xef\xbb\xbf{"version":"0.2.0"}'):
            job=self.job()
            with self.subTest(body=body):
                self.run_job(job.pk,result=report(body))
                job.refresh_from_db()
                self.assertEqual(job.status,"failed")

    def test_text_stdout_is_not_accepted_as_evidence(self):
        job=self.job()
        self.run_job(job.pk,result=subprocess.CompletedProcess([],0,'{"version":"0.2.0"}',b""))
        job.refresh_from_db(); self.assertEqual((job.status,job.error),("failed","TypeError"))

    def test_output_limit_and_nonzero_exit(self):
        for effect,expected in ((OutputLimitExceeded("too big"),"OutputLimitExceeded"),(subprocess.TimeoutExpired(["x"],150),"TimeoutExpired")):
            job=self.job()
            with self.subTest(expected=expected), patch("scans.tasks.run_bounded",side_effect=effect):
                execute_job(job.pk)
                job.refresh_from_db()
                self.assertEqual((job.status,job.error),("failed",expected))
        job=self.job()
        self.run_job(job.pk,result=subprocess.CompletedProcess([],3,b"",b""))
        job.refresh_from_db(); self.assertEqual((job.status,job.error),("failed","CalledProcessError"))

    @override_settings(QA_SCANNER_WORKER=True)
    def test_scanner_worker_refuses_lab_jobs(self):
        job=self.job()
        self.run_job(job.pk).assert_not_called()
        job.refresh_from_db()
        self.assertEqual(job.error,"PermissionError: Scanner worker accepts remote jobs only")


@override_settings(QA_ACTIVE_SCANNER=True,QA_NETWORK_POLICY=TEST_POLICY_PATH)
class QueueSeparationTests(TestCase):
    def setUp(self):
        User=get_user_model()
        self.superuser=User.objects.create_user(username="queue-root",is_staff=True,is_superuser=True)
        remote=Asset.objects.create(name="queue remote",scope="remote",enabled=True,target_ip=GLOBAL_IP,protocol="tls",port=443)
        self.remote=Authorization.objects.create(asset=remote,mode="tls",approved_by=self.superuser,reference="synthetic",valid_until=timezone.now()+timedelta(hours=1),target_snapshot=target_config(remote))
        lab=Asset.objects.create(name="queue lab",scope="lab",enabled=True)
        self.lab=Authorization.objects.create(asset=lab,mode="drill",approved_by=self.superuser,reference="synthetic",valid_until=timezone.now()+timedelta(hours=1))
        from django_otp import DEVICE_ID_SESSION_KEY
        from django_otp.plugins.otp_totp.models import TOTPDevice
        device=TOTPDevice.objects.create(user=self.superuser,name="t",confirmed=True)
        self.client.force_login(self.superuser); session=self.client.session; session[DEVICE_ID_SESSION_KEY]=device.persistent_id; session.save()

    @patch("scans.job_views.publish_remote")
    @patch("scans.job_views.execute_job")
    def test_routing(self,task,remote):
        # Remote iş yalnızca scanner broker üreticisine; lab işi yalnızca varsayılan (lab) broker'a
        self.assertEqual(self.client.post("/jobs/launch/",{"mode":"tls","authorization":self.remote.pk}).status_code,302)
        job=Job.objects.get()
        remote.assert_called_once_with(job.pk)
        self.assertIsInstance(remote.call_args.args[0],int)
        task.delay.assert_not_called(); task.apply_async.assert_not_called()
        Job.objects.update(status="completed"); task.reset_mock(); remote.reset_mock()
        with override_settings(QA_CONTAINER_MODE=True):
            self.assertEqual(self.client.post("/jobs/launch/",{"mode":"drill","authorization":self.lab.pk}).status_code,302)
        lab_job=Job.objects.get(mode="drill")
        task.delay.assert_called_once_with(lab_job.pk)
        task.apply_async.assert_not_called(); remote.assert_not_called()

    def test_remote_job_fails_closed_without_scanner_broker(self):
        with override_settings(QA_SCANNER_BROKER_URL=None), patch("scans.job_views.execute_job") as task:
            self.client.post("/jobs/launch/",{"mode":"tls","authorization":self.remote.pk})
        job=Job.objects.get()
        self.assertEqual((job.status,job.error),("failed","Queue unavailable"))
        task.delay.assert_not_called(); task.apply_async.assert_not_called()

    def test_scanner_producer_uses_only_the_scanner_broker(self):
        import scans.brokers as brokers
        brokers._app=None
        with override_settings(QA_SCANNER_BROKER_URL="memory://scanner"):
            with patch("celery.app.base.Celery.send_task") as send:
                brokers.publish_remote(7)
            self.assertEqual(brokers.scanner_app().conf.broker_url,"memory://scanner")
            self.assertEqual(brokers.scanner_app().conf.accept_content,["json"])
        send.assert_called_once()
        self.assertEqual(send.call_args.args,("scans.tasks.execute_job",))
        self.assertEqual((send.call_args.kwargs["args"],send.call_args.kwargs["queue"]),([7],"scanner"))
        # Scanner üreticisi "current app" olmamalı: lab işleri varsayılan (lab) broker'da kalır
        from celery import current_app
        self.assertEqual(current_app.main,"quantumweb")
        self.assertEqual(execute_job.app.conf.broker_url,settings.CELERY_BROKER_URL)
        self.assertNotEqual(execute_job.app.conf.broker_url,"memory://scanner")
        for bad in ("7",True,0,-1,7.0,2**63):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                brokers.publish_remote(bad)
        brokers._app=None

    @override_settings(QA_SCANNER_WORKER=False)
    def test_lab_worker_refuses_remote_jobs(self):
        job=Job.objects.create(mode="tls",authorization=self.remote,requested_by=self.superuser,authorization_snapshot=self.remote.snapshot())
        with patch("scans.tasks.run_bounded") as run:
            execute_job(job.pk)
        job.refresh_from_db()
        self.assertEqual(job.error,"PermissionError: Scanner queue or approved target mismatch")
        run.assert_not_called()


class AtomicClaimTests(TransactionTestCase):
    def test_concurrent_claims_have_one_winner(self):
        user=get_user_model().objects.create_user(username="claim-user")
        asset=Asset.objects.create(name="claim lab",scope="lab",enabled=True)
        auth=Authorization.objects.create(asset=asset,mode="drill",approved_by=user,reference="r",valid_until=timezone.now()+timedelta(hours=1))
        job=Job.objects.create(mode="drill",authorization=auth,requested_by=user)
        barrier=threading.Barrier(8); results=[]
        def claim():
            try:
                barrier.wait()
                results.append(Job.objects.filter(pk=job.pk,status="queued").update(status="running"))
            finally:
                connection.close()
        threads=[threading.Thread(target=claim) for _ in range(8)]
        for t in threads: t.start()
        for t in threads: t.join()
        self.assertEqual(sorted(results),[0]*7+[1])
