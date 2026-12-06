#!/usr/bin/env bash
# Runtime image'ın read-only root filesystem ve /tmp tmpfs ile çalışabildiğini izole ortamda değerlendirir.
# Web (gunicorn + statik dosyalar), lab pipeline ve Django kontrolü test edilir. Production'a dokunmaz.
# Kullanım: tools/check_readonly_runtime.sh <runtime-image> <postgres-image>
set -euo pipefail
IMAGE="${1:?runtime image required}"
PG="${2:?postgres image required}"
NAME="qa-readonly-$$-${RANDOM}"
PW="$(openssl rand -hex 16)"
HARDEN=(--read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m --cap-drop ALL --security-opt no-new-privileges:true)
cleanup() { docker rm -f -v "${NAME}-db" "${NAME}-web" >/dev/null 2>&1 || true; docker network rm "${NAME}" >/dev/null 2>&1 || true; }
trap cleanup EXIT
docker network create --internal "${NAME}" >/dev/null
docker run -d --name "${NAME}-db" --network "${NAME}" -e POSTGRES_USER=quantumagility -e POSTGRES_DB=quantumagility -e POSTGRES_PASSWORD="${PW}" "${PG}" >/dev/null
for _ in $(seq 1 30); do docker exec "${NAME}-db" pg_isready -U quantumagility >/dev/null 2>&1 && break; sleep 1; done
ENV=(-e QA_EXTRA_HOSTS="${NAME}-web" -e QA_DB_HOST="${NAME}-db" -e QA_DB_PORT=5432 -e POSTGRES_PASSWORD="${PW}" -e DJANGO_SECRET_KEY=readonly-check -e QA_BROKER_URL=memory:// -e QA_CONTAINER_MODE=1)

echo "== migrate (read-only rootfs)"
docker run --rm --network "${NAME}" "${HARDEN[@]}" "${ENV[@]}" "${IMAGE}" python manage.py migrate -v 0
echo "== web: gunicorn + static (read-only rootfs)"
docker run -d --name "${NAME}-web" --network "${NAME}" "${HARDEN[@]}" "${ENV[@]}" "${IMAGE}" \
  sh -ec 'test -f /app/staticfiles/.prebuilt || python manage.py collectstatic --noinput; exec gunicorn quantumweb.wsgi:application --bind 0.0.0.0:8000 --workers 2' >/dev/null
for _ in $(seq 1 30); do docker logs "${NAME}-web" 2>&1 | grep -q "Booting worker" && break; sleep 1; done
docker run --rm --network "${NAME}" "${HARDEN[@]}" "${IMAGE}" python -c "
import urllib.request
for path in ('/admin/login/', '/static/admin/css/base.css'):
    r = urllib.request.urlopen('http://${NAME}-web:8000' + path, timeout=10)
    print(path, r.status, len(r.read()))
"
echo "== lab pipeline validation (read-only rootfs, no network)"
docker run --rm --network none "${HARDEN[@]}" "${IMAGE}" python lab_pipeline.py validation | python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["counts"]["FAIL"]==0 and r["counts"]["INCONCLUSIVE"]==0, r["counts"]; print("validation", r["counts"])'
echo "== key lifecycle drill (read-only rootfs)"
docker run --rm --network none "${HARDEN[@]}" "${IMAGE}" python lab_pipeline.py keys | python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["passed"]; print("keys", len(r["tests"]), "passed")'
echo "read-only runtime: ok"
