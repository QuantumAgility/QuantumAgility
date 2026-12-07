#!/usr/bin/env bash
set -euo pipefail
OLD=${1:?old runtime}; NEW=${2:?new runtime}; PG=${3:?postgres}; REDIS=${4:?redis}
HERE=$(cd "$(dirname "$0")/.." && pwd)
N=qa-worker-upgrade-$$
W=$(mktemp -d); S=$W/secrets
trap 'docker rm -fv "$N-worker" "$N-db" "$N-redis" >/dev/null 2>&1 || true; docker network rm "$N" >/dev/null 2>&1 || true; rm -rf "$W"' EXIT
chmod 711 "$W"
python3 "$HERE/tools/redis_secrets.py" "$S" >/dev/null
docker network create --internal "$N" >/dev/null
pw=$(openssl rand -hex 24)
docker run -d --name "$N-db" --network "$N" --network-alias db -e POSTGRES_USER=quantumagility -e POSTGRES_DB=quantumagility -e POSTGRES_PASSWORD="$pw" "$PG" >/dev/null
docker run -d --name "$N-redis" --network "$N" --network-alias redis --user 999:1000 --cap-drop ALL -v "$HERE/deploy/redis/redis.conf:/usr/local/etc/redis/redis.conf:ro" -v "$S/redis-lab.acl:/run/secrets/redis.acl:ro" "$REDIS" redis-server /usr/local/etc/redis/redis.conf >/dev/null
for i in $(seq 30); do docker exec "$N-db" pg_isready -h 127.0.0.1 -U quantumagility >/dev/null 2>&1 && break; sleep 1; done
printf '{"schema":"qa-network-policy-1","protected_networks":[{"network":"172.30.10.0/24","label":"rehearsal"}],"private_networks":[]}\n' > "$W/policy.json"
chmod 644 "$W/policy.json"
common=(--network "$N" --cap-drop ALL --security-opt no-new-privileges:true -e QA_DB_HOST=db -e QA_DB_PORT=5432 -e POSTGRES_PASSWORD="$pw" -e DJANGO_SECRET_KEY=rehearsal -e QA_CONTAINER_MODE=1 -e QA_ACTIVE_SCANNER=0 -e QA_NETWORK_POLICY=/run/qa/network-policy.json -v "$W/policy.json:/run/qa/network-policy.json:ro")
app(){ local img=$1; shift; docker run --rm "${common[@]}" -e QA_BROKER_URL_FILE=/run/secrets/broker-url -v "$S/broker-lab-web.url:/run/secrets/broker-url:ro" -v "$HERE/tools/rehearsal:/rehearsal:ro" "$img" "$@"; }
worker(){ docker run -d --name "$N-worker" "${common[@]}" -e QA_BROKER_URL_FILE=/run/secrets/broker-url -v "$S/broker-lab-worker.url:/run/secrets/broker-url:ro" "$1" celery -A quantumweb worker --concurrency=1 --loglevel=INFO --without-mingle --without-gossip --without-heartbeat -Q celery >/dev/null; }
stop(){ docker stop -t 30 "$N-worker" >/dev/null; docker rm "$N-worker" >/dev/null; }
summary(){ app "$1" python /rehearsal/broker_steps.py summary | sed -n 's/^SUMMARY //p'; }
compare(){ python3 -c 'import json,sys; a,b=map(json.loads,sys.argv[1:]); assert all(a[k]==b[k] for k in ("counts","jobs","evidence")); assert all(e["verify"] for e in b["evidence"]); assert not b["active_scanner"]' "$1" "$2"; }
app "$OLD" python manage.py migrate --noinput >/dev/null
worker "$OLD"
app "$OLD" python /rehearsal/broker_steps.py seed > "$W/seed.log"
before=$(summary "$OLD")
stop
docker exec "$N-db" pg_dump -U quantumagility -Fc quantumagility > "$W/pre-upgrade.dump"
test -s "$W/pre-upgrade.dump"
docker exec "$N-db" createdb -U quantumagility qa_restore
docker exec -i "$N-db" pg_restore --exit-on-error -U quantumagility -d qa_restore < "$W/pre-upgrade.dump"
# Compare restored rows independently using the old schema and runtime.
restored=$(app "$OLD" python manage.py shell -c 'from django.db import connections; connections.close_all(); connections["default"].settings_dict["NAME"]="qa_restore"; import sys,json; sys.path.insert(0,"/rehearsal"); from broker_steps import summary; print("SUMMARY "+json.dumps(summary()))' | sed -n 's/^SUMMARY //p')
compare "$before" "$restored"
echo "PASS independent backup restore"
echo "PASS old worker seed and database backup"
app "$NEW" python manage.py migrate --noinput
app "$NEW" python manage.py migrate --check
compare "$before" "$(summary "$NEW")"
echo "PASS upgrade preserves jobs and evidence"
worker "$NEW"
app "$NEW" python /rehearsal/broker_steps.py lab_job > "$W/new.log"
grep '^LABJOB' "$W/new.log" | grep '"status": "completed"'
stop
newstate=$(summary "$NEW")
app "$NEW" python manage.py migrate scans 0011 --noinput
app "$OLD" python manage.py migrate --check
compare "$newstate" "$(summary "$OLD")"
echo "PASS rollback preserves jobs and evidence"
worker "$OLD"
app "$OLD" python /rehearsal/broker_steps.py lab_job > "$W/rollback.log"
grep '^LABJOB' "$W/rollback.log" | grep '"status": "completed"'
stop
! docker logs "$N-redis" 2>&1 | grep -q CRITICAL
echo "PASS same ACL broker and old worker after rollback"
