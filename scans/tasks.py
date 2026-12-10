import logging, subprocess, sys, time, secrets
from boundedproc import minimal_env, run_bounded
from strict_json import strict_loads
from celery import shared_task
from django.db import transaction
from django.conf import settings
from .models import Scan,Job
from .job_state import JOB_BUDGET, owned, quarantine_owned, transition, lock_running, JobStateConflict, claim_job, RUNNING, COMPLETED, FAILED
from .job_heartbeat import heartbeat
from assessment import assess
from .audit import record_scan
from .methodology import record_methods
from .authorization import LAB_MODES, ReauthorizationRequired
from netpolicy import NetworkPolicyError, check_target, load_policy
from .targets import target_config
from sshkeys import canonical_host_key
from probe_ipc import request_probe, WORKER_TIMEOUT_SECONDS
from egress_client import release_grant, request_grant, ACK_WAIT_SECONDS, EgressDenied

logger=logging.getLogger(__name__)
# Scanner ve lab çıktısı JSON'dur; bu sınırın üstü hatalı veya kötü niyetli kabul edilir
MAX_REPORT_BYTES=8*1024*1024
SUBPROCESS_TIMEOUT=150
# Job.id BigAutoField (PostgreSQL bigint) aralığı
MAX_JOB_ID=2**63-1

@shared_task(ignore_result=True)
def execute_job(job_id):
    # Task argümanı JSON ile gelir; yalnızca pozitif tamsayı job ID kabul edilir (bool, str, float reddedilir)
    if type(job_id) is not int or not 1<=job_id<=MAX_JOB_ID:
        logger.warning("execute_job rejected invalid job id type=%s",type(job_id).__name__)
        return
    # Atomik claim: aynı mesaj iki kez teslim edilse bile yalnızca bir worker queued -> running geçişini yapar
    deadline = time.monotonic() + JOB_BUDGET.total_seconds()
    token = claim_job(job_id)
    if token is None:
        return
    with heartbeat(job_id, token) as lost:
        _execute_owned(job_id, token, lost, deadline)

def _execute_owned(job_id, token, lost, deadline):
    def remaining(cap):
        budget = min(cap, deadline-time.monotonic())
        if budget <= 0 or lost.is_set():
            raise TimeoutError("job budget exhausted or ownership lost")
        return budget
    job=Job.objects.get(pk=job_id)
    uncertain_remote = False
    try:
        if not job.authorization:
            raise PermissionError("Authorization missing")
        remote=job.authorization.asset.scope=='remote'
        policy=None
        if remote:
            # Politika bu job için bir kez yüklenir; yetki, hedef ve scanner kontrolü aynı politika nesnesini kullanır
            try:
                policy=load_policy(settings.QA_NETWORK_POLICY)
            except NetworkPolicyError as exc:
                raise ReauthorizationRequired(f"network policy unavailable: {exc}")
        # Yetki, job oluşturulduğundaki snapshot'tan değil güncel politika ve hedeften yeniden değerlendirilir
        allowed,reason=job.authorization.review(job.mode,policy=policy)
        if not allowed:
            raise ReauthorizationRequired(reason)
        if remote:
            # Job kuyruğa alındıktan sonra politika değiştiyse çalıştırılmaz (fail-closed)
            queued=(job.authorization_snapshot or {}).get('network_policy') or {}
            if queued.get('sha256')!=policy.sha256:
                raise ReauthorizationRequired('network policy changed since the job was queued')
        snapshot=job.authorization.snapshot(policy=policy)
        snapshot["requested_by_id"]=job.requested_by_id
        base=["docker","run","--rm","--cap-drop","ALL","--security-opt","no-new-privileges","--memory","256m","--cpus","1"]
        if remote:
            if not settings.QA_SCANNER_WORKER or job.authorization_snapshot.get('target')!=snapshot.get('target'):
                raise PermissionError('Scanner queue or approved target mismatch')
            target=snapshot['target']
            # Çalıştırmadan hemen önce asset'in güncel hali yeniden doğrulanır ve onaylı snapshot ile karşılaştırılır
            if target_config(job.authorization.asset,policy=policy)!=target:
                raise PermissionError('Asset changed after authorization')
            # Ağ politikası çalıştırma anında yeniden uygulanır; eski job snapshot'ı politikayı atlayamaz
            private_ok,_=job.authorization.private_approval_status()
            decision=check_target(target['ip'],target['port'],policy,allow_private=private_ok)
            if decision.category!=target['address_class']:
                raise PermissionError('Address class changed after authorization')
            host_key=None
            if job.mode=='ssh':
                # Snapshot'taki anahtar yeniden ayrıştırılır; kanonik biçim ve parmak izi birebir eşleşmeli
                host_key=canonical_host_key(target['ssh_host_key'])
                if host_key.openssh!=target['ssh_host_key'] or host_key.fingerprint!=target['ssh_host_key_sha256']:
                    raise PermissionError('Host key snapshot is not canonical')
            # Independent 63-bit CSPRNG identity; journals remain fail-closed across DB restores.
            operation_id = secrets.randbelow(MAX_JOB_ID) + 1
            logger.info("remote job %s operation %s", job_id, operation_id)
            request={"job_id":operation_id,"mode":job.mode,"ip":target["ip"],"port":target["port"],
                     "server_name":target["server_name"],"ssh_host_key":target["ssh_host_key"],
                     "ssh_host_key_sha256":target["ssh_host_key_sha256"],"policy_sha256":policy.sha256,
                     "allow_private":decision.category=="private"}
            # Kernel izni: root helper operatör onayı ve host durumuyla doğrulamadan probe'a gidilmez.
            # Worker'ın isteği tek başına izin oluşturmaz; ack olmadan job başarısız olur (fail-closed).
            if not owned(job_id, token).exists():
                raise JobStateConflict("job ownership lost")
            grant_timeout = remaining(ACK_WAIT_SECONDS)
            uncertain_remote = True
            try:
                nonce,expires_at=request_grant(operation_id,target["ip"],target["port"],timeout=grant_timeout)
            except EgressDenied as exc:
                if exc.code == "not_approved":
                    uncertain_remote = False
                raise
            try:
                # Yanıt, worker'ın kendi politika nesnesi ve adres kararıyla birebir doğrulanır (fail-closed)
                if not owned(job_id, token).exists():
                    raise JobStateConflict("job ownership lost")
                report=request_probe(request,policy=policy,address_class=decision.category,timeout=remaining(min(WORKER_TIMEOUT_SECONDS,expires_at-time.time())),cancel=lost.is_set)
            finally:
                release_grant(operation_id,target["ip"],target["port"],nonce,timeout=max(0.1,min(ACK_WAIT_SECONDS,deadline-time.monotonic())))
            # Worker-observed root-helper acknowledgements, not a probe attestation.
            report = {**report, "kernel_egress": {
                "schema": "qa-kernel-egress-observation-1",
                "operation_id": operation_id,
                "ip": target["ip"], "port": target["port"],
                "grant": "acknowledged", "release": "acknowledged",
                "grant_expires_at": expires_at,
                "scope": "root-helper acknowledgements; not continuous kernel attestation",
            }}
            uncertain_remote = False
        elif settings.QA_SCANNER_WORKER:
            raise PermissionError('Scanner worker accepts remote jobs only')
        elif settings.QA_CONTAINER_MODE:
            if job.mode not in LAB_MODES: raise PermissionError("Container mode supports lab only")
            args=[sys.executable,str(settings.BASE_DIR/"fire_drill.py")] if job.mode=="drill" else [sys.executable,str(settings.BASE_DIR/"lab_pipeline.py"),job.mode]
        # DEVELOPMENT ONLY: aşağıdaki container dışı (QA_CONTAINER_MODE=0) modlar yerel geliştirme içindir;
        # production compose QA_CONTAINER_MODE=1 kullanır ve bu dallara girmez.
        elif job.mode=="drill":
            args=base+["--network","none","--entrypoint","python3","quantumagility:pqc-0.4","/app/fire_drill.py"]
        elif job.mode=="tls":
            args=base+["--network","host","quantumagility:pqc-0.4","tls","--target","localhost"]
        elif job.mode=="ssh":
            args=[str(settings.BASE_DIR/".venv/bin/python"),str(settings.BASE_DIR/"scanner.py"),"ssh","--target","localhost","--known-hosts",str(settings.BASE_DIR/"reports/local-known-hosts")]
        else:
            raise ValueError("Invalid mode")
        if not remote:
            p=run_bounded(args,timeout=remaining(SUBPROCESS_TIMEOUT),max_bytes=MAX_REPORT_BYTES,env=minimal_env(),cwd=settings.BASE_DIR,cancel=lambda: lost.is_set() or time.monotonic() >= deadline)
            if p.returncode!=0:
                raise subprocess.CalledProcessError(p.returncode,args[:3])
            if not isinstance(p.stdout,bytes):
                raise TypeError("subprocess evidence must be bytes")
            report=strict_loads(p.stdout)

        assessment=assess(report) if job.mode in ("tls","ssh") else {}
        with transaction.atomic():
            lock_running(job_id, token)
            scan=Scan.objects.create(mode=job.mode,target=(f"{target['ip']}:{target['port']}" if remote else "isolated-lab" if job.mode in LAB_MODES else "localhost"),evidence=report,assessment=assessment)
            record_methods(scan)
            record_scan(scan,asset=job.authorization.asset,authorization_snapshot=snapshot)
            if not transition(job_id, RUNNING, COMPLETED, scan=scan, token=token):
                raise JobStateConflict("completion lost ownership")
    except Exception as exc:
        # Yetki hatalarında neden de kaydedilir (yalnızca kendi ürettiğimiz mesajlar); diğerlerinde yalnızca tip
        error=f"{type(exc).__name__}: {exc}" if isinstance(exc,PermissionError) else type(exc).__name__
        if uncertain_remote:
            quarantine_owned(job_id, token, error)
        else:
            transition(job_id, RUNNING, FAILED, error=error, token=token)
