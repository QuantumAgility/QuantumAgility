#!/usr/bin/env bash
set -euo pipefail
app=${1:?runtime image}
pg=${2:?postgres image}
redis=${3:?redis image}
N=qa-worker-deadline-$$
D=$(mktemp -d)
trap 'docker rm -fv "$N-worker" "$N-db" "$N-redis" >/dev/null 2>&1 || true; docker network rm "$N" >/dev/null 2>&1 || true; rm -rf "$D"' EXIT
chmod 755 "$D"
cat > "$D/lab_pipeline.py" <<'PY'
import os,time
print("deadline-fixture-start",flush=True)
with open("/tmp/qa-deadline-child","w") as f: f.write(str(os.getpid())+" "+str(time.monotonic()))
time.sleep(300)
print("{}")
PY
cat > "$D/worker.py" <<'PY'
import os,django
os.environ.setdefault("DJANGO_SETTINGS_MODULE","quantumweb.settings")
django.setup()
from scans import tasks
tasks.SUBPROCESS_TIMEOUT=300
from quantumweb.celery import app
app.worker_main(["worker","-Q","celery","--concurrency=1","--loglevel=INFO","--without-mingle","--without-gossip","--without-heartbeat"])
PY
chmod 644 "$D/"*.py
docker network create --internal "$N" >/dev/null
pw=$(openssl rand -hex 16)
docker run -d --name "$N-db" --network "$N" -e POSTGRES_USER=quantumagility -e POSTGRES_DB=quantumagility -e POSTGRES_PASSWORD="$pw" "$pg" >/dev/null
docker run -d --name "$N-redis" --network "$N" "$redis" >/dev/null
for i in $(seq 1 30); do docker exec "$N-db" pg_isready -h 127.0.0.1 -U quantumagility >/dev/null 2>&1 && break; sleep 1; done
common=(--network "$N" -e QA_DB_HOST="$N-db" -e QA_DB_PORT=5432 -e POSTGRES_PASSWORD="$pw" -e QA_BROKER_URL="redis://$N-redis:6379/0" -e DJANGO_SECRET_KEY=isolated-test-only -e QA_CONTAINER_MODE=1)
run(){ docker run --rm "${common[@]}" "$app" "$@"; }
run python manage.py migrate --noinput >/dev/null
docker run -d --name "$N-worker" "${common[@]}" -v "$D/lab_pipeline.py:/app/lab_pipeline.py:ro" -v "$D/worker.py:/app/deadline_worker.py:ro" "$app" python /app/deadline_worker.py >/dev/null
run python manage.py shell -c 'from django.contrib.auth import get_user_model
from django.utils import timezone
from datetime import timedelta
from scans.models import Asset,Authorization,Job
from scans.tasks import execute_job
u=get_user_model().objects.create_user(username="fixture",is_staff=True)
a=Asset.objects.create(name="fixture",scope="lab",enabled=True)
auth=Authorization.objects.create(asset=a,mode="validation",approved_by=u,reference="fixture",valid_until=timezone.now()+timedelta(hours=1))
j=Job.objects.create(mode="validation",authorization=auth)
execute_job.delay(j.pk)'
for i in $(seq 1 30); do docker exec "$N-worker" test -s /tmp/qa-deadline-child && break; sleep 1; done
docker exec "$N-worker" python -c 'import os;os.kill(int(open("/tmp/qa-deadline-child").read().split()[0]),0)'
run python manage.py shell -c 'from scans.models import Job
j=Job.objects.get(); assert j.status=="running"; assert (j.deadline_at-j.heartbeat_at).total_seconds()<=180'
echo "PASS child started; waiting for actual 180-second job deadline"
# Observe the actual termination time, not merely absence after a fixed sleep.
docker exec "$N-worker" python -c 'import os,time
pid,start=open("/tmp/qa-deadline-child").read().split()
pid=int(pid); start=float(start)
while True:
    try: os.kill(pid,0)
    except ProcessLookupError: break
    assert time.monotonic()-start<190,"child exceeded deadline"
    time.sleep(.2)
elapsed=time.monotonic()-start
print("child elapsed",elapsed)
assert 175<=elapsed<=190,elapsed'
sleep 15
docker exec "$N-worker" python -c 'import os
p=int(open("/tmp/qa-deadline-child").read().split()[0])
try: os.kill(p,0)
except ProcessLookupError: pass
else: raise AssertionError("child survived deadline")'
run python manage.py shell -c 'from scans.models import Job,Scan
from scans.job_state import quarantine_expired
quarantine_expired()
j=Job.objects.get(); print("terminal",j.status,"error",j.error); assert j.status in ("orphaned","failed"),j.status; assert j.error in ("ProcessCancelled","TimeoutExpired","Worker lease or execution deadline expired"),j.error; assert j.owner_token is None; assert j.lease_until is None; assert not Scan.objects.exists(); print("PASS deadline: child stopped, terminal, no scan")'
