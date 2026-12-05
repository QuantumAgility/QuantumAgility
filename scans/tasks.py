import json, subprocess, sys, tempfile
from pathlib import Path
from celery import shared_task
from django.db import transaction
from django.conf import settings
from .models import Scan,Job
from assessment import assess
from .audit import record_scan
from .methodology import record_methods
from .authorization import LAB_MODES

@shared_task(ignore_result=True)
def execute_job(job_id):
    if not Job.objects.filter(pk=job_id,status="queued").update(status="running"):
        return
    job=Job.objects.get(pk=job_id)
    try:
        if not job.authorization or not job.authorization.permits(job.mode):
            raise PermissionError("Authorization missing or expired")
        snapshot=job.authorization.snapshot()
        snapshot["requested_by_id"]=job.requested_by_id
        base=["docker","run","--rm","--cap-drop","ALL","--security-opt","no-new-privileges","--memory","256m","--cpus","1"]
        remote=job.authorization.asset.scope=='remote'
        if remote:
            if not settings.QA_SCANNER_WORKER or job.authorization_snapshot.get('target')!=snapshot.get('target'):
                raise PermissionError('Scanner queue or approved target mismatch')
            target=snapshot['target']
            args=[sys.executable,str(settings.BASE_DIR/'scanner.py'),job.mode,'--target',target['ip'],'--port',str(target['port'])]
            if job.mode=='tls' and target['server_name']:
                args+=['--server-name',target['server_name']]
        elif settings.QA_SCANNER_WORKER:
            raise PermissionError('Scanner worker accepts remote jobs only')
        elif settings.QA_CONTAINER_MODE:
            if job.mode not in LAB_MODES: raise PermissionError("Container mode supports lab only")
            args=[sys.executable,str(settings.BASE_DIR/"fire_drill.py")] if job.mode=="drill" else [sys.executable,str(settings.BASE_DIR/"lab_pipeline.py"),job.mode]
        elif job.mode=="drill":
            args=base+["--network","none","--entrypoint","python3","quantumagility:pqc-0.4","/app/fire_drill.py"]
        elif job.mode=="tls":
            args=base+["--network","host","quantumagility:pqc-0.4","tls","--target","localhost"]
        elif job.mode=="ssh":
            args=[str(settings.BASE_DIR/".venv/bin/python"),str(settings.BASE_DIR/"scanner.py"),"ssh","--target","localhost","--known-hosts",str(settings.BASE_DIR/"reports/local-known-hosts")]
        else:
            raise ValueError("Invalid mode")
        with tempfile.TemporaryDirectory() as tmp:
            if remote and job.mode=='ssh':
                keyfile=Path(tmp)/'known_hosts'
                host=target['ip'] if target['port']==22 else f"[{target['ip']}]:{target['port']}"
                keyfile.write_text(host+' '+target['ssh_host_key']+'\n')
                args+=['--known-hosts',str(keyfile)]
            p=subprocess.run(args,capture_output=True,text=True,timeout=150,check=True,cwd=settings.BASE_DIR)
        report=json.loads(p.stdout)
        assessment=assess(report) if job.mode in ("tls","ssh") else {}
        with transaction.atomic():
            scan=Scan.objects.create(mode=job.mode,target=(f"{target['ip']}:{target['port']}" if remote else "isolated-lab" if job.mode in LAB_MODES else "localhost"),evidence=report,assessment=assessment)
            record_methods(scan)
            record_scan(scan,asset=job.authorization.asset,authorization_snapshot=snapshot)
            Job.objects.filter(pk=job_id).update(status="completed",scan=scan)
    except Exception as exc:
        Job.objects.filter(pk=job_id).update(status="failed",error=type(exc).__name__)
