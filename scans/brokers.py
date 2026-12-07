"""Remote tarama işlerinin ayrı broker'a (redis-scanner) yayınlanması.

Lab işleri uygulamanın varsayılan Celery uygulamasıyla `celery` kuyruğuna gider (lab broker). Remote
işler yalnızca `scanner` kuyruğuna ve yalnızca scanner broker'ına gider; bu broker'ın kimliği yalnızca
web'de (üretici) ve scanner-worker'da (tüketici) bulunur. Lab worker scanner broker'ına bağlanamaz.
"""
from celery import Celery
from django.conf import settings

TASK_NAME = "scans.tasks.execute_job"
QUEUE = "scanner"
MAX_JOB_ID = 2**63 - 1
_app = None


class ScannerBrokerUnavailable(RuntimeError):
    pass


def scanner_app():
    global _app
    url = settings.QA_SCANNER_BROKER_URL
    if not url:
        raise ScannerBrokerUnavailable("scanner broker not configured")
    if _app is None or _app.conf.broker_url != url:
        # set_as_current=False: aksi halde bu uygulama "current app" olur ve sonraki lab işleri
        # (shared_task.delay) scanner broker'ına gider (entegrasyon testinde yakalandı)
        app = Celery("quantumweb-scanner-producer", set_as_current=False)
        # Varsayılan uygulamayla aynı serializer ve olay ayarları (yalnızca JSON, olay yok)
        app.conf.update(broker_url=url, task_serializer="json", accept_content=["json"], result_serializer="json",
                        event_serializer="json", task_ignore_result=True, task_send_sent_event=False,
                        worker_enable_remote_control=False, broker_connection_retry_on_startup=False,
                        # Varsayılan kuyruk `scanner`: Celery varsayılan `celery` kuyruğunu bu broker'da bildirmez
                        # (ACL yalnızca `scanner*` anahtarlarına izin verir)
                        task_default_queue=QUEUE, task_default_exchange=QUEUE, task_default_routing_key=QUEUE)
        _app = app
    return _app


def publish_remote(job_id):
    """Tek bir pozitif int job ID'yi scanner kuyruğuna yayınlar; hata durumunda istisna yükselir."""
    # execute_job ile aynı aralık (Job.id BigAutoField / PostgreSQL bigint)
    if type(job_id) is not int or not 1 <= job_id <= MAX_JOB_ID:
        raise ValueError("job id must be a positive int64")
    scanner_app().send_task(TASK_NAME, args=[job_id], queue=QUEUE,
                            retry_policy={"max_retries": 2, "interval_start": 0, "interval_step": 0.2})
