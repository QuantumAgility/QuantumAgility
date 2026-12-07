"""Broker yükseltmesi/geri alması öncesi bekleyen iş denetimi (v0.18.1 ve v0.18.2 kodu içinde çalışır).

Uygulama container'ında, uygulamanın kendi broker kimliğiyle çalışır (v0.18.1: QA_BROKER_URL; v0.18.2:
QA_BROKER_URL_FILE). Kuyruk uzunluklarını (öncelik alt kuyrukları dahil), ack edilmemiş teslimatları
(`unacked_index`) ve veritabanındaki queued/running job'ları sayar. Herhangi biri sıfırdan büyükse
yükseltme güvenli değildir ve çıkış kodu 1'dir. Yalnızca okur; hiçbir şeyi değiştirmez.

    python /ops/broker_upgrade_check.py --queues celery[,scanner]

v0.18.2'de tüketici kimliği yalnızca kendi kuyruğunun anahtarlarını okuyabilir: lab broker'ı için
`--queues celery` (worker kimliği), scanner broker'ı için `--queues scanner` (scanner-worker kimliği).
Çıktıda broker URL'si veya parola yer almaz.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, "/app")
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "quantumweb.settings")
import django  # noqa: E402

django.setup()

from django.conf import settings  # noqa: E402
from kombu import Connection  # noqa: E402


def broker_state(queues):
    out = {"queues": {}, "unacked": None, "unacked_hash": None, "errors": []}
    with Connection(settings.CELERY_BROKER_URL, connect_timeout=5) as conn:
        channel = conn.default_channel
        client = channel.client
        for queue in queues:
            total = 0
            for pri in channel.priority_steps:
                try:
                    total += int(client.llen(channel._q_for_pri(queue, pri)))
                except Exception as exc:       # izin yoksa: bilinmiyor → güvenli değil
                    out["errors"].append(f"llen {queue}: {type(exc).__name__}")
                    total = None
                    break
            out["queues"][queue] = total
        try:
            out["unacked"] = len(client.zrange(channel.unacked_index_key, 0, -1))
        except Exception as exc:
            out["errors"].append(f"unacked: {type(exc).__name__}")
        try:
            out["unacked_hash"] = int(client.hlen(channel.unacked_key))
        except Exception as exc:
            out["errors"].append(f"unacked hash: {type(exc).__name__}")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--queues", default="celery")
    ap.add_argument("--no-db", action="store_true", help="veritabanı sayımını atla (yalnızca broker)")
    args = ap.parse_args()
    queues = args.queues.split(",")
    if not queues or any(q not in {"celery", "scanner"} for q in queues) or len(set(queues)) != len(queues):
        ap.error("expected distinct celery/scanner queue names")
    report = {"broker": broker_state(queues)}
    if not args.no_db:
        from scans.models import Job
        report["jobs"] = {s: Job.objects.filter(status=s).count() for s in ("queued", "running", "orphaned")}
    b = report["broker"]
    pending = (b["errors"] or b["unacked"] is None or b["unacked"] > 0
               or b["unacked_hash"] is None or b["unacked_hash"] > 0
               or any(v is None or v > 0 for v in b["queues"].values())
               or any(report.get("jobs", {}).values()))
    report["safe"] = not pending
    print("UPGRADE_CHECK " + json.dumps(report, sort_keys=True))
    return 0 if report["safe"] else 1


if __name__ == "__main__":
    sys.exit(main())
