#!/usr/bin/env bash
# Gerçek Redis + Celery worker ile serializer ve task argümanı güvenlik testi.
# Geçici internal ağ, geçici Redis ve worker kullanır; her durumda temizler.
# Kullanım: tools/ci_celery_e2e.sh <app-image> <redis-image>
set -euo pipefail
APP="${1:?app image required}"
REDIS="${2:?redis image required}"
NAME="qa-celery-e2e-$$-${RANDOM}"
PASSWORD="$(openssl rand -hex 24)"
URL="redis://:${PASSWORD}@${NAME}-redis:6379/0"
cleanup() {
  docker rm -f -v "${NAME}-redis" "${NAME}-worker" >/dev/null 2>&1 || true
  docker network rm "${NAME}" >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker network create --internal "${NAME}" >/dev/null
docker run -d --name "${NAME}-redis" --network "${NAME}" "${REDIS}" redis-server --requirepass "${PASSWORD}" >/dev/null
docker run -d --name "${NAME}-worker" --network "${NAME}" --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m --cap-drop ALL --security-opt no-new-privileges:true -e QA_BROKER_URL="${URL}" -e DJANGO_SECRET_KEY=ci-only \
  -e POSTGRES_PASSWORD=ci-only "${APP}" celery -A quantumweb worker -Q celery --concurrency=1 --loglevel=INFO >/dev/null

for _ in $(seq 1 30); do
  docker logs "${NAME}-worker" 2>&1 | grep -q " ready\." && break
  sleep 1
done
docker logs "${NAME}-worker" 2>&1 | grep -q " ready\." || { echo "worker did not start"; exit 1; }

docker run --rm --network "${NAME}" -e QA_BROKER_URL="${URL}" -e DJANGO_SECRET_KEY=ci-only -e POSTGRES_PASSWORD=ci-only "${APP}" python -c '
import os, django
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "quantumweb.settings"); django.setup()
from quantumweb.celery import app
app.send_task("scans.tasks.execute_job", args=[999999], serializer="pickle", queue="celery")
app.send_task("scans.tasks.execute_job", args=["999999"], serializer="json", queue="celery")
app.send_task("scans.tasks.execute_job", args=[2**63], serializer="json", queue="celery")
# Remote control kapalı: broadcast komutu worker tarafından işlenmemeli
app.control.broadcast("add_consumer", arguments={"queue": "scanner"})
'

ok=0
for _ in $(seq 1 20); do
  logs="$(docker logs "${NAME}-worker" 2>&1)"
  if grep -q "Refusing to deserialize untrusted content of type pickle" <<<"${logs}" \
     && [ "$(grep -c 'execute_job rejected invalid job id' <<<"${logs}")" -ge 2 ]; then ok=1; break; fi
  sleep 1
done
logs="$(docker logs "${NAME}-worker" 2>&1)"
# Parola hiçbir log satırında açık görünmemeli
if grep -qF "${PASSWORD}" <<<"${logs}"; then echo "FAIL: broker password visible in worker logs"; exit 1; fi
if grep -q "Started consuming from scanner" <<<"${logs}"; then echo "FAIL: remote control command was processed"; exit 1; fi
if [ "${ok}" != 1 ]; then echo "FAIL: expected rejections not observed"; sed -E 's#redis://:[^@]*@#redis://:<redacted>@#' <<<"${logs}" | tail -20; exit 1; fi
echo "celery e2e: pickle refused, invalid job ids dropped, remote control ignored, password not logged"
