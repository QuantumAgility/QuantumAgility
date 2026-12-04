import os,json
from pathlib import Path
os.environ.setdefault("DJANGO_SETTINGS_MODULE","quantumweb.settings")
import django
django.setup()
from scans.models import Scan
from assessment import assess
for name in ("tls","ssh","lab"):
    report=json.loads(Path(f"reports/{name}-v02.json").read_text())
    Scan.objects.get_or_create(mode=report["mode"],target=report["target"] if name!="lab" else "isolated-lab",evidence=report,defaults={"assessment":assess(report)})
report=json.loads(Path("reports/fire-drill-v04.json").read_text())
Scan.objects.get_or_create(mode="drill",target="isolated-lab",evidence=report)
print("Stored reports:",Scan.objects.count())
