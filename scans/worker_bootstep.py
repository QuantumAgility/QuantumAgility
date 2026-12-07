"""Timer runs in Celery consumer parent, including when the task pool is idle."""
from celery import bootsteps

class HealthStep(bootsteps.StartStopStep):
    requires = {"celery.worker.consumer:Connection"}
    def start(self, consumer):
        from django.conf import settings
        from .worker_health import INTERVAL
        self.role = "scanner" if settings.QA_SCANNER_WORKER else "lab"
        self.timer = consumer.timer.call_repeatedly(INTERVAL,self.check)
    def check(self):
        from django.db import connections
        from .worker_health import tick, logger
        try:
            tick(self.role)
        except Exception:
            logger.warning("worker health update failed (%s)",self.role)
        finally:
            connections.close_all()
    def stop(self, consumer):
        if getattr(self,"timer",None) is not None:
            self.timer.cancel()
    shutdown = stop
