#!/usr/bin/env python3
"""qa-fwlab-01 içinde (root) entegre, yetkili remote tarama: gerçek Celery producer → ACL'li redis-scanner →
gerçek scanner-worker (production runtime image) → root helper (spool/ack) → iki kernel katmanı → probe →
evidence (PostgreSQL). YALNIZCA tek kullanımlık lab VM'i içindir; hedefler sentetik fixture'lardır.

Önkoşul: `qa_fwlab_kernel.py setup` (fixture, helper, probe-net, probe). Kullanım:
  qa_fwlab_e2e.py run <src> <tag>      kurulum + pozitif ve negatif uçtan uca senaryolar
  qa_fwlab_e2e.py teardown <src> <tag>
Lab'a özgü sapmalar (production'da değil): QA_ACTIVE_SCANNER=1 yalnızca bu container'larda, sentetik
ağ politikası, sentetik operatör onayı. Sonuçlar qa_fwlab_kernel ile aynı JSONL dosyasına yazılır.
"""
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import qa_fwlab_kernel as k  # noqa: E402  (argv: <cmd> <src> <tag>)

SRC, TAG = k.SRC, k.TAG
NET = f"{k.PROJECT}_backend"
SECRETS = "/opt/qa-lab/secrets"
POLICY = "/etc/qa-lab/network-policy.json"
PREFIX = "qa-e2e"
RUNTIME = f"qa-lab/runtime:{TAG}"
DBPW_FILE = "/opt/qa-lab/e2e-db-password"


def sh(*a, **kw):
    return k.sh(*a, **kw)


def dbpw():
    with open(DBPW_FILE) as f:
        return f.read().strip()


def app_env(extra=()):
    return ["-e", "DJANGO_SECRET_KEY=lab-e2e", "-e", f"POSTGRES_PASSWORD={dbpw()}", "-e", "QA_DB_HOST=db", "-e", "QA_DB_PORT=5432",
            "-e", "QA_CONTAINER_MODE=1", "-e", f"QA_NETWORK_POLICY={POLICY}", "-v", f"{POLICY}:{POLICY}:ro", *extra]


HARD = ["--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=32m"]


def django(code, extra=(), user="65534:65534"):
    """Runtime image'ında tek seferlik Django betiği; son JSON satırını döndürür."""
    p = sh(["docker", "run", "--rm", "-i", "--network", NET, "--user", user, *HARD, *app_env(extra), RUNTIME, "python", "-"],
           input="import os,json,django\nos.environ.setdefault('DJANGO_SETTINGS_MODULE','quantumweb.settings');django.setup()\n" + code,
           check=False, timeout=180)
    lines = [l for l in p.stdout.splitlines() if l.startswith("{")]
    if not lines:
        return {"error": (p.stderr or p.stdout)[-600:]}
    return json.loads(lines[-1])


SEED = r'''
from datetime import timedelta
from django.contrib.auth import get_user_model
from django.utils import timezone
from netpolicy import load_policy
from django.conf import settings
from scans.models import Asset, Authorization
from scans.targets import target_config
policy = load_policy(settings.QA_NETWORK_POLICY)
U = get_user_model()
user = U.objects.filter(username="lab-operator").first() or U.objects.create_superuser("lab-operator", "op@example.invalid", "unused")
out = {}
for name, ip in (("approved-tls", "44.31.0.12"), ("unapproved-tls", "44.31.0.11")):
    a, _ = Asset.objects.get_or_create(name=name, defaults=dict(scope="remote", enabled=True, target_ip=ip, protocol="tls", port=443, server_name="fixture.qa-lab.test"))
    auth = Authorization.objects.filter(asset=a, mode="tls").first() or Authorization.objects.create(
        asset=a, mode="tls", approved_by=user, reference="lab-e2e", valid_until=timezone.now() + timedelta(hours=2),
        target_snapshot=target_config(a, policy=policy))
    out[name] = {"auth": auth.pk, "permits": auth.review("tls", policy=policy)}
print(json.dumps(out))
'''

LAUNCH = r'''
# job_views.launch ile aynı adımlar: politika, yetki kontrolü, snapshot, ayrı scanner broker'ına yayın
import sys
from django.conf import settings
from netpolicy import load_policy
from scans.models import Authorization, Job
from scans.brokers import publish_remote
policy = load_policy(settings.QA_NETWORK_POLICY)
auth = Authorization.objects.select_related("asset").get(pk=AUTH)
ok = auth.permits("tls", policy=policy)
job = Job.objects.create(mode="tls", authorization=auth, authorization_snapshot=auth.snapshot(policy=policy))
publish_remote(job.pk)
print(json.dumps({"job": job.pk, "permits": ok}))
'''

RESULT = r'''
from scans.models import Job, EvidenceRecord
j = Job.objects.get(pk=JOB)
out = {"status": j.status, "error": j.error, "scan": None}
if j.scan_id:
    s = j.scan
    ev = s.evidence or {}
    recs = [r for r in EvidenceRecord.objects.all() if getattr(r, "scan_id", None) == s.pk] if hasattr(EvidenceRecord, "scan_id") else []
    out["scan"] = {"target": s.target, "mode": s.mode, "report_version": ev.get("version"), "execution_context": ev.get("execution_context"),
                   "network_policy": ev.get("network_policy"), "baseline": (ev.get("result") or {}).get("baseline", {}).get("established"),
                   "sni": (ev.get("result") or {}).get("sni"), "assessment_keys": sorted((s.assessment or {}).keys())[:8]}
    out["evidence_records"] = [{"pk": r.pk, "verify": r.verify(), "sha256": r.sha256} for r in EvidenceRecord.objects.order_by("-pk")[:3]]
print(json.dumps(out, default=str))
'''


# Yalnızca veritabanı okuyan yardımcı: broker kimliği yok
READER = ["-e", "QA_BROKER_DISABLED=1"]


def wait_job(job, timeout=240):
    end = time.time() + timeout
    while time.time() < end:
        r = django(RESULT.replace("JOB", str(job)), READER)
        if r.get("status") in ("completed", "failed"):
            return r
        time.sleep(3)
    return django(RESULT.replace("JOB", str(job)), READER)


def setup():
    os.makedirs("/opt/qa-lab", exist_ok=True)
    if not os.path.exists(DBPW_FILE):
        fd = os.open(DBPW_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, os.urandom(16).hex().encode())
        os.close(fd)
    if not os.path.isdir(SECRETS):
        sh(["python3", "-I", f"{SRC}/tools/redis_secrets.py", SECRETS])
    sh(["python3", "-I", f"{SRC}/tools/redis_secrets.py", "--verify", SECRETS])
    for c in ("db", "redis-scanner", "scanner"):
        sh(["docker", "rm", "-f", "-v", f"{PREFIX}-{c}"], check=False)
    sh(["docker", "run", "-d", "--name", f"{PREFIX}-db", "--network", NET, "--network-alias", "db", "-e", "POSTGRES_DB=quantumagility",
        "-e", "POSTGRES_USER=quantumagility", "-e", f"POSTGRES_PASSWORD={dbpw()}", f"qa-lab/postgres:{TAG}"])
    sh(["docker", "run", "-d", "--name", f"{PREFIX}-redis-scanner", "--network", NET, "--network-alias", "redis-scanner",
        "--user", "999:1000", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
        "-v", f"{SRC}/deploy/redis/redis.conf:/usr/local/etc/redis/redis.conf:ro",
        "-v", f"{SECRETS}/redis-scanner.acl:/run/secrets/redis.acl:ro", f"qa-lab/redis:{TAG}", "redis-server", "/usr/local/etc/redis/redis.conf"])
    for _ in range(60):
        if sh(["docker", "exec", f"{PREFIX}-db", "pg_isready", "-U", "quantumagility"], check=False).returncode == 0:
            break
        time.sleep(1)
    time.sleep(2)
    p = sh(["docker", "run", "--rm", "--network", NET, *HARD, *app_env(["-e", "QA_BROKER_DISABLED=1"]), RUNTIME,
            "python", "manage.py", "migrate", "-v", "0"], check=False, timeout=300)
    if p.returncode:
        raise RuntimeError("migrate failed: " + p.stderr[-400:])


def start_worker(active="1"):
    sh(["docker", "rm", "-f", f"{PREFIX}-scanner"], check=False)
    vols = ["-v", f"{k.PROJECT}_probe_socket:/run/qa-probe:ro",
            "-v", "/var/lib/quantumagility/egress/requests:/var/lib/quantumagility/egress/requests",
            "-v", "/var/lib/quantumagility/egress/acks:/var/lib/quantumagility/egress/acks:ro",
            "-v", f"{SECRETS}/broker-scanner-worker.url:/run/secrets/broker-url:ro"]
    sh(["docker", "run", "-d", "--name", f"{PREFIX}-scanner", "--network", NET, "--user", "65531:65534", "--group-add", "65532",
        "--pids-limit", "64", "--memory", "512m", *HARD, *app_env(["-e", f"QA_ACTIVE_SCANNER={active}", "-e", "QA_SCANNER_WORKER=1",
        "-e", "QA_BROKER_URL_FILE=/run/secrets/broker-url"]), *vols, RUNTIME,
        "celery", "-A", "quantumweb", "worker", "--concurrency=1", "--loglevel=INFO", "-Q", "scanner",
        "--without-mingle", "--without-gossip", "--without-heartbeat"])
    for _ in range(60):
        if " ready." in sh(["docker", "logs", f"{PREFIX}-scanner"], check=False).stderr:
            return True
        time.sleep(1)
    return False


PRODUCER = ["-e", "QA_ACTIVE_SCANNER=1", "-e", "QA_BROKER_DISABLED=1", "-e", "QA_SCANNER_BROKER_URL_FILE=/run/secrets/scanner-broker-url",
            "-v", f"{SECRETS}/broker-scanner-web.url:/run/secrets/scanner-broker-url:ro"]


def run():
    os.makedirs(k.OUT, exist_ok=True)
    pid = k.probe_pid()
    k.clear_approvals()
    setup()
    seed = django(SEED, ["-e", "QA_ACTIVE_SCANNER=1", "-e", "QA_BROKER_DISABLED=1"])
    ready = start_worker()
    approval = k.approve("44.31.0.12", 443, "LAB-E2E")

    # --- E1: yetkili tarama, uçtan uca ---
    s0 = k.snap(pid)
    launch = django(LAUNCH.replace("AUTH", str(seed["approved-tls"]["auth"])), PRODUCER)
    # Taramanın ortasında iki katmanda da izin elementi bulunmalı
    seen = {"host": [], "netns": []}
    end = time.time() + 60
    while time.time() < end and not (seen["host"] and seen["netns"]):
        h, n = k.elements(k.HOST_TABLE), k.elements(k.NETNS_TABLE, pid)
        seen["host"] = seen["host"] or h or []
        seen["netns"] = seen["netns"] or n or []
        time.sleep(0.2)
    res = wait_job(launch["job"]) if "job" in launch else {"error": launch}
    s1 = k.snap(pid)
    time.sleep(7)
    after = {"host": k.elements(k.HOST_TABLE), "netns": k.elements(k.NETNS_TABLE, pid)}
    acks = sorted(os.listdir("/var/lib/quantumagility/egress/acks"))
    job = launch.get("job")
    import re
    logs = sh(["docker", "logs", f"{PREFIX}-scanner"], check=False)
    matches = re.findall(rf"remote job {job} operation (\d+)", logs.stdout + logs.stderr)
    operation = int(matches[-1]) if matches else None
    ack_docs = {}
    for kind in ("grant", "release"):
        try:
            with open(f"/var/lib/quantumagility/egress/acks/{operation}-{kind}.json") as f:
                d = json.load(f)
                ack_docs[kind] = {"status": d["status"], "code": d["code"], "ip": d["ip"], "port": d["port"]}
        except OSError:
            ack_docs[kind] = None
    with open("/var/lib/qa-egress/jobs.journal") as f:
        in_journal = str(operation) in f.read().split()
    scan = res.get("scan") or {}
    ok = (ready and seed["approved-tls"]["permits"][0] and res.get("status") == "completed" and scan.get("target") == "44.31.0.12:443"
          and scan.get("baseline") is True and seen["host"] == ["44.31.0.12:443"] and seen["netns"] == ["44.31.0.12:443"]
          and after == {"host": [], "netns": []} and ack_docs.get("grant", {}) and ack_docs["grant"]["status"] == "granted"
          and ack_docs.get("release") and ack_docs["release"]["status"] == "released" and in_journal
          and all(r["verify"] for r in res.get("evidence_records", [])))
    k.record("E1", "Integrated authorized remote scan: producer → redis-scanner (ACL) → scanner worker → helper → kernel → probe → evidence",
             "job completed; evidence stored (probe report, baseline TLS, SNI); grant acked and both layers held exactly the target "
             "during the scan; release acked and both sets empty afterwards; job id in the helper journal; evidence records verify",
             {"seed": seed, "worker_ready": ready, "approval": approval.get("id"), "launch": launch, "result": res,
              "elements_during": seen, "elements_after": after, "acks": ack_docs, "helper_journal": in_journal}, ok,
             counters=k.delta(s0, s1))

    # Monitoring uses the same real worker and operator-approved fixture.
    scheduled = django(r"""
from scans.models import Authorization, MonitorPlan, MonitorRun
from scans.monitor_scheduler import tick
auth=Authorization.objects.get(pk=AUTH)
plan=MonitorPlan.objects.create(authorization=auth,owner=auth.approved_by,enabled=True,
    policy={"schema":"qa-readiness-policy-1","required":["default_hybrid"],"minimum_score":0,"minimum_coverage":0})
status=tick()
print(json.dumps({"status":status,"job":MonitorRun.objects.get(plan=plan).job_id}))
""".replace("AUTH",str(seed["approved-tls"]["auth"])), PRODUCER)
    observed = wait_job(scheduled["job"]) if "job" in scheduled else {}
    collected = django(r"""
from scans.monitor_scheduler import collect
from scans.monitor_notifications import alerts
from scans.models import MonitorRun
collect()
run=MonitorRun.objects.get(job_id=JOB)
print(json.dumps({"processed":run.processed,"verdict":run.result.get("verdict"),"alerts":alerts()}))
""".replace("JOB",str(scheduled.get("job",0))), READER)
    k.record("E5","Scheduled monitoring through real scanner and persistent notification export",
             "completed scan, processed observation, exported baseline alert, empty kernel grants",
             {"scheduled":scheduled,"observed":observed,"collected":collected},
             scheduled.get("status")=="submitted" and observed.get("status")=="completed"
             and collected.get("processed") is True and collected.get("verdict") in ("PASS","FAIL","INCONCLUSIVE")
             and any(a["job_id"]==scheduled.get("job") and {"kind":"baseline"} in a["events"] for a in collected.get("alerts",{}).get("alerts",[]))
             and k.elements(k.HOST_TABLE)==[] and k.elements(k.NETNS_TABLE,pid)==[])

    # --- E2: onaysız hedef (yetki var, operatör egress onayı yok) → kernel izni yok, probe çağrılmaz ---
    n0 = k.fx_log_len()
    s2 = k.snap(pid)
    launch2 = django(LAUNCH.replace("AUTH", str(seed["unapproved-tls"]["auth"])), PRODUCER)
    res2 = wait_job(launch2["job"]) if "job" in launch2 else {"error": launch2}
    s3 = k.snap(pid)
    ok2 = res2.get("status") == "failed" and "not_approved" in (res2.get("error") or "") and k.fx_log_len() == n0 \
        and k.elements(k.HOST_TABLE) == [] and k.elements(k.NETNS_TABLE, pid) == []
    k.record("E2", "Integrated: authorized asset without operator egress approval fails closed",
             "worker gets not_approved from the helper, job failed with that reason, no element added, fixture sees no connection",
             {"launch": launch2, "result": res2}, ok2, counters=k.delta(s2, s3))

    # --- E3: scanner worker, QA_ACTIVE_SCANNER=0 (production varsayılanı) → remote job reddedilir ---
    start_worker(active="0")
    launch3 = django(LAUNCH.replace("AUTH", str(seed["approved-tls"]["auth"])), PRODUCER)
    res3 = wait_job(launch3["job"]) if "job" in launch3 else {"error": launch3}
    els3 = {"host": k.elements(k.HOST_TABLE), "netns": k.elements(k.NETNS_TABLE, pid)}
    ok3 = res3.get("status") == "failed" and "active scanner disabled" in (res3.get("error") or "") and els3 == {"host": [], "netns": []}
    k.record("E3", "Integrated: production default QA_ACTIVE_SCANNER=0 on the scanner worker refuses the remote job",
             "job failed (active scanner disabled) before any grant request; sets empty", {"launch": launch3, "result": res3, "elements": els3}, ok3)

    # --- E4: Redis/Celery sırları ve probe ayrımı ---
    w = sh(["docker", "inspect", f"{PREFIX}-scanner"]).stdout
    probe_env = sh(["docker", "inspect", "-f", "{{json .Config.Env}}", k.cid_of(k.PROJECT, "probe")]).stdout
    pw = [l.split(":")[2].split("@")[0] for l in (open(f"{SECRETS}/{n}").read() for n in os.listdir(SECRETS) if n.endswith(".url"))]
    logs = sh(["docker", "logs", f"{PREFIX}-scanner"], check=False)
    leak = any(p in w or p in logs.stdout + logs.stderr for p in pw)
    probe_clean = not any(s in probe_env for s in ("BROKER", "REDIS", "POSTGRES", "DJANGO", "QA_DB"))
    acl = sh(["docker", "logs", f"{PREFIX}-redis-scanner"], check=False).stdout
    k.record("E4", "Integrated: no broker password in worker inspect/logs, probe has no broker/database configuration, no AOF errors",
             "passwords absent; probe env has no broker/DB variables; redis-scanner log has no CRITICAL",
             {"leak": leak, "probe_clean": probe_clean, "redis_critical": acl.count("CRITICAL")}, not leak and probe_clean and "CRITICAL" not in acl)
    k.clear_approvals()
    sh(["docker", "rm", "-f", f"{PREFIX}-scanner"], check=False)


def teardown():
    for c in ("scanner", "redis-scanner", "db"):
        sh(["docker", "rm", "-f", "-v", f"{PREFIX}-{c}"], check=False)
    shutil.rmtree(SECRETS, ignore_errors=True)
    if os.path.exists(DBPW_FILE):
        os.unlink(DBPW_FILE)


if __name__ == "__main__":
    {"run": run, "teardown": teardown}[sys.argv[1]]()
    print(json.dumps({"ran": [r["id"] for r in k.RESULTS], "failed": [r["id"] for r in k.RESULTS if r["result"] != "PASS"]}))
