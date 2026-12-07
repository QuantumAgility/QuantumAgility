import os
from celery import Celery
os.environ.setdefault("DJANGO_SETTINGS_MODULE","quantumweb.settings")
app=Celery("quantumweb")
app.config_from_object("django.conf:settings",namespace="CELERY")
app.autodiscover_tasks()

from scans.worker_bootstep import HealthStep
app.steps["consumer"].add(HealthStep)
