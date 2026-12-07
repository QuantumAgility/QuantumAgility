#!/usr/bin/env bash
set -euo pipefail
app="${1:?runtime image required}"
pg="${2:?postgres image required}"
N=qa-deadline-$$
trap 'docker rm -fv "$N-db" >/dev/null 2>&1 || true; docker network rm "$N" >/dev/null 2>&1 || true' EXIT
docker network create --internal "$N" >/dev/null
pw=$(openssl rand -hex 16)
docker run -d --name "$N-db" --network "$N" -e POSTGRES_USER=quantumagility -e POSTGRES_DB=quantumagility -e POSTGRES_PASSWORD="$pw" "$pg" >/dev/null
for i in $(seq 1 30); do docker exec "$N-db" pg_isready -h 127.0.0.1 -U quantumagility >/dev/null 2>&1 && break; sleep 1; done
run(){ docker run --rm --network "$N" -e QA_DB_HOST="$N-db" -e QA_DB_PORT=5432 -e POSTGRES_PASSWORD="$pw" -e QA_BROKER_URL=memory:// -e DJANGO_SECRET_KEY=isolated-test-only "$app" "$@"; }
run python manage.py migrate --noinput >/dev/null
run python manage.py shell -c 'import time
from scans.models import Job,Scan
from scans.job_state import claim_job,renew,quarantine_expired,transition
from django.db import connection
j=Job.objects.create(mode="validation")
start=time.monotonic()
t=claim_job(j.pk)
j.refresh_from_db()
deadline=j.deadline_at
assert (deadline-j.heartbeat_at).total_seconds()==180
while time.monotonic()-start<180.5:
    time.sleep(min(10,max(0,180.5-(time.monotonic()-start))))
    ok=renew(j.pk,t)
    j.refresh_from_db()
    assert j.deadline_at==deadline
    assert j.lease_until<=deadline
    print(round(time.monotonic()-start,2),ok,flush=True)
    if not ok:
        assert time.monotonic()-start>=180
        break
assert not renew(j.pk,t)
assert not transition(j.pk,"running","failed",error="stale",token=t)
assert quarantine_expired()==1
assert not Scan.objects.exists()
with connection.cursor() as c:
    c.execute("SHOW lock_timeout")
    assert c.fetchone()[0]=="5s"
    c.execute("SHOW statement_timeout")
    assert c.fetchone()[0]=="15s"
print("PASS real 180-second deadline and database timeout settings")'
