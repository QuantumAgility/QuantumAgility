"""Renew only a live lease using a separate thread-local database connection."""
import logging
from contextlib import contextmanager
from threading import Event, Thread
from django.db import connections
from .job_state import renew, HEARTBEAT_INTERVAL

logger = logging.getLogger(__name__)

@contextmanager
def heartbeat(job_id, token):
    stop = Event()
    lost = Event()
    def loop():
        try:
            while not stop.wait(HEARTBEAT_INTERVAL):
                try:
                    if not renew(job_id, token):
                        lost.set()
                        return
                except Exception:
                    logger.warning("job heartbeat failed for %s", job_id)
                    lost.set()
                    return
        finally:
            connections.close_all()
    thread = Thread(target=loop, name="qa-job-heartbeat", daemon=True)
    thread.start()
    try:
        yield lost
    finally:
        stop.set()
        thread.join(timeout=2)
