#!/usr/bin/env bash
# Broker ayrımı entegrasyon testi: iki gerçek Redis (ACL dosyası, default kapalı), gerçek PostgreSQL,
# gerçek Celery lab worker ve scanner worker, gerçek üretici (web kodu). Kimlikler tools/redis_secrets.py
# ile geçici bir dizine üretilir; her durumda temizlenir. Parolalar hiçbir çıktıya yazılmaz.
# Kullanım: tools/ci_broker_isolation.sh <runtime-image> <redis-image> <postgres-image>
set -uo pipefail
die() { echo "FATAL $*" >&2; exit 1; }
APP="${1:?runtime image}"; REDIS="${2:?redis image}"; PG="${3:?postgres image}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
N="qa-broker-$$-${RANDOM}"
W="$(mktemp -d -t qa-broker-XXXXXX)"; S="$W/secrets"
PGPW="$(openssl rand -hex 16)"
fails=0; passes=0
cleanup() {
  if [ "${KEEP:-0}" = 1 ]; then echo "$OBS" > "$W/observer"; echo "kept: $N ($W)"; return; fi
  docker rm -f -v "$N-pg" "$N-redis" "$N-rscan" "$N-lab" "$N-scan" "$N-badworker" >/dev/null 2>&1
  docker network rm "$N" >/dev/null 2>&1; rm -rf "$W"
}
trap cleanup EXIT
ok() { echo "PASS $*"; passes=$((passes+1)); }
bad() { echo "FAIL $*"; fails=$((fails+1)); }
expect() { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }

python3 "$HERE/tools/redis_secrets.py" "$S" >/dev/null || { echo "secret generation failed"; exit 1; }
pw() { sed -E 's#^redis://[^:]+:([^@]+)@.*#\1#' "$S/$1"; }
# Yalnızca test: ACL LOG ve anahtar varlığını okuyan gözlemci (üretim ACL'ine eklenmez)
OBS="$(openssl rand -hex 24)"
for f in redis-lab.acl redis-scanner.acl; do
  cp "$S/$f" "$W/$f"; chmod 644 "$W/$f"
  printf 'user qa-test-observer on #%s resetkeys resetchannels -@all +acl|log +exists +llen ~*\n' "$(printf %s "$OBS" | sha256sum | cut -c1-64)" >> "$W/$f"
done
cp "$HERE/deploy/redis/redis.conf" "$W/redis.conf"; chmod 644 "$W/redis.conf"

docker network create --internal "$N" >/dev/null
docker run -d --name "$N-pg" --network "$N" -e POSTGRES_DB=quantumagility -e POSTGRES_USER=quantumagility -e POSTGRES_PASSWORD="$PGPW" "$PG" >/dev/null || die "PostgreSQL start failed"
for inst in redis:redis-lab.acl rscan:redis-scanner.acl; do
  name=${inst%%:*}; acl=${inst#*:}; alias=$([ "$name" = redis ] && echo redis || echo redis-scanner)
  docker run -d --name "$N-$name" --network "$N" --network-alias "$alias" --user 999:1000 --cap-drop ALL --security-opt no-new-privileges:true \
    -v "$W/redis.conf:/usr/local/etc/redis/redis.conf:ro" -v "$W/$acl:/run/secrets/redis.acl:ro" \
    --health-cmd 'redis-cli ping 2>&1 | grep -q NOAUTH' --health-interval 1s "$REDIS" redis-server /usr/local/etc/redis/redis.conf >/dev/null
done
APPENV=(-e DJANGO_SECRET_KEY=ci-only -e POSTGRES_PASSWORD="$PGPW" -e QA_DB_HOST="$N-pg" -e QA_DB_PORT=5432 -e QA_CONTAINER_MODE=1)
HARD=(--read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m --cap-drop ALL --security-opt no-new-privileges:true)
migrated=0
for _ in $(seq 60); do docker run --rm --network "$N" "${APPENV[@]}" -e QA_BROKER_DISABLED=1 "$APP" python manage.py migrate -v 0 >/dev/null 2>&1 && { migrated=1; break; }; sleep 1; done
[ "$migrated" = 1 ] || die "migration failed"
for _ in $(seq 30); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$N-redis")$(docker inspect -f '{{.State.Health.Status}}' "$N-rscan")" = healthyhealthy ] && break; sleep 1; done
expect "both brokers healthy via NOAUTH healthcheck (no credentials)" test "$(docker inspect -f '{{.State.Health.Status}}' "$N-redis")$(docker inspect -f '{{.State.Health.Status}}' "$N-rscan")" = healthyhealthy

WORKER=(celery -A quantumweb worker --concurrency=1 --loglevel=INFO --without-mingle --without-gossip --without-heartbeat)
docker run -d --name "$N-lab" --network "$N" "${HARD[@]}" "${APPENV[@]}" -e QA_BROKER_URL_FILE=/run/secrets/broker-url \
  -v "$S/broker-lab-worker.url:/run/secrets/broker-url:ro" "$APP" "${WORKER[@]}" -Q celery >/dev/null
docker run -d --name "$N-scan" --network "$N" "${HARD[@]}" "${APPENV[@]}" -e QA_SCANNER_WORKER=1 -e QA_BROKER_URL_FILE=/run/secrets/broker-url \
  -v "$S/broker-scanner-worker.url:/run/secrets/broker-url:ro" --user 65531:65534 "$APP" "${WORKER[@]}" -Q scanner >/dev/null
for _ in $(seq 40); do docker logs "$N-lab" 2>&1 | grep -q " ready\." && docker logs "$N-scan" 2>&1 | grep -q " ready\." && break; sleep 1; done
expect "lab worker ready with qa-lab-worker identity" bash -c "docker logs '$N-lab' 2>&1 | grep -q ' ready\.'"
expect "scanner worker ready with qa-scanner-worker identity" bash -c "docker logs '$N-scan' 2>&1 | grep -q ' ready\.'"

# Üretici: web ile aynı kod yolu (execute_job.delay → lab broker; brokers.publish_remote → scanner broker)
producer() {
  docker run --rm --network "$N" "${HARD[@]}" "${APPENV[@]}" -e QA_BROKER_URL_FILE=/run/secrets/broker-url \
    -e QA_SCANNER_BROKER_URL_FILE=/run/secrets/scanner-broker-url -v "$S/broker-lab-web.url:/run/secrets/broker-url:ro" \
    -v "$S/broker-scanner-web.url:/run/secrets/scanner-broker-url:ro" "$@"
}
PRODUCE='
import json, os, sys, time, django
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "quantumweb.settings"); django.setup()
from scans.models import Job
from scans.tasks import execute_job
from scans.brokers import publish_remote
lab = Job.objects.create(mode="drill"); remote = Job.objects.create(mode="tls")
done = Job.objects.create(mode="drill", status="completed")
execute_job.delay(lab.pk)
publish_remote(remote.pk)
execute_job.delay(done.pk)            # yinelenen/eski teslimat: atomik claim nedeniyle no-op
end = time.time() + 30
while time.time() < end and Job.objects.filter(pk__in=[lab.pk, remote.pk], status__in=["queued", "running"]).exists():
    time.sleep(0.5)
out = {k: list(Job.objects.filter(pk=j.pk).values_list("status", "error"))[0] for k, j in (("lab", lab), ("remote", remote), ("done", done))}
out["ids"] = [lab.pk, remote.pk, done.pk]
print(json.dumps(out))
'
R=$(producer "$APP" python -c "$PRODUCE" 2>"$W/producer.err" | tail -1)
echo "   jobs: $R"
# Hata ayıklama çıktısı: URL'ler maskelenir
[ -n "$R" ] || sed -E 's#rediss?://[^@ ]*@#redis://<redacted>@#g' "$W/producer.err" | tail -15
expect "lab job executed via lab broker (claimed, failed closed: no authorization)" python3 -c 'import json,sys; r=json.loads(sys.argv[1]); sys.exit(r["lab"]!=["failed","PermissionError: Authorization missing"])' "$R"
expect "remote job executed via scanner broker (claimed, failed closed: no authorization)" python3 -c 'import json,sys; r=json.loads(sys.argv[1]); sys.exit(r["remote"]!=["failed","PermissionError: Authorization missing"])' "$R"
expect "completed job not re-claimed on redelivery" python3 -c 'import json,sys; r=json.loads(sys.argv[1]); sys.exit(r["done"]!=["completed",""])' "$R"
LAB_IDS=$(python3 -c 'import json,sys; r=json.loads(sys.argv[1]); print(r["ids"][0], r["ids"][2])' "$R" 2>/dev/null)
REM_ID=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["ids"][1])' "$R" 2>/dev/null)
expect "lab worker received only lab jobs" bash -c "n=\$(docker logs '$N-lab' 2>&1 | grep -c 'execute_job\[.*\] received'); [ \"\$n\" = 2 ]"
expect "scanner worker received only the remote job" bash -c "n=\$(docker logs '$N-scan' 2>&1 | grep -c 'execute_job\[.*\] received'); [ \"\$n\" = 1 ]"

# Redis istemcisi: parola REDISCLI_AUTH ile (komut satırında değil); gözlemci yalnızca bu testte vardır
rc() { # rc <container> <user> <password-or-file> <cmd...>
  local host=$1 user=$2 p=$3; shift 3
  [ -f "$S/$p" ] && p=$(pw "$p")
  docker exec -e REDISCLI_AUTH="$p" "$N-$host" redis-cli --no-auth-warning --user "$user" "$@" 2>&1
}
# redis-cli (tty olmadan) her alanı ayrı satıra yazar; her ACL LOG kaydında tam bir "reason" satırı vardır
aclcount() { rc "$1" qa-test-observer "$OBS" ACL LOG | grep -cx reason ; }
expect "ACL LOG empty on lab broker after real publish/consume/claim" test "$(aclcount redis)" = 0
expect "ACL LOG empty on scanner broker after real publish/consume" test "$(aclcount rscan)" = 0
expect "lab broker never held scanner keys" bash -c "[ \"\$(docker exec -e REDISCLI_AUTH='$OBS' '$N-redis' redis-cli --no-auth-warning --user qa-test-observer EXISTS scanner _kombu.binding.scanner)\" = 0 ]"
expect "scanner broker never held lab keys" bash -c "[ \"\$(docker exec -e REDISCLI_AUTH='$OBS' '$N-rscan' redis-cli --no-auth-warning --user qa-test-observer EXISTS celery _kombu.binding.celery)\" = 0 ]"

# Unacked teslimatın geri yüklenmesi (retry/redelivery): lab worker durdurulur; tüketici kimliğiyle kombu
# mesajı alır, ack etmeden kapatır; ikinci tüketici aynı mesajı tekrar alır. Sonra ACL LOG yine boş olmalı.
docker stop -t 15 "$N-lab" >/dev/null
RESTORE='
import json, os, sys, django
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "quantumweb.settings"); django.setup()
from django.conf import settings
from kombu import Connection
mode = sys.argv[1]
if mode == "publish":
    from scans.tasks import execute_job
    execute_job.delay(987654321)
    print("published")
else:
    with Connection(settings.CELERY_BROKER_URL) as c:
        q = c.SimpleQueue("celery")
        m = q.get(block=True, timeout=10)
        body = m.headers.get("id")
        if mode == "take-and-drop":
            q.close()   # ack yok: kanal kapanınca kombu mesajı kuyruğa geri koyar
            print(json.dumps({"id": body}))
        else:
            m.ack(); q.close(); print(json.dumps({"id": body, "redelivered": m.delivery_info.get("redelivered")}))
'
producer "$APP" python -c "$RESTORE" publish >/dev/null 2>&1
consumer() { docker run --rm --network "$N" "${HARD[@]}" "${APPENV[@]}" -e QA_BROKER_URL_FILE=/run/secrets/broker-url -v "$S/broker-lab-worker.url:/run/secrets/broker-url:ro" "$APP" python -c "$RESTORE" "$1" 2>&1 | tail -1; }
A=$(consumer take-and-drop); B=$(consumer take-and-ack)
expect "unacked message restored and redelivered to the next consumer" python3 -c 'import json,sys; a,b=json.loads(sys.argv[1]),json.loads(sys.argv[2]); sys.exit(not a["id"] or a["id"]!=b["id"])' "$A" "$B"
expect "ACL LOG still empty after restore (consumer ACL covers kombu restore)" test "$(aclcount redis)" = 0
docker start "$N-lab" >/dev/null
for _ in $(seq 30); do [ "$(docker logs "$N-lab" 2>&1 | grep -c ' ready\.')" -ge 2 ] && break; sleep 1; done
expect "ACL LOG empty after worker restart (visibility restore at startup)" test "$(aclcount redis)" = 0

# Kalıcılık: kombu'nun MULTI/EXEC ile yazdığı unacked defteri ve geri yükleme, Redis yeniden başlatıldığında AOF'tan
# eksiksiz yüklenmeli (default kapalıyken AOF replay'i default izinleriyle denetlenir; rehearsal bulgusu)
TXN=$'MULTI\nHSET unacked persist-probe x\nZADD unacked_index 1 persist-probe\nRPUSH celery persist-probe\nEXEC\n'
docker exec -i -e REDISCLI_AUTH="$(pw broker-lab-worker.url)" "$N-redis" redis-cli --no-auth-warning --user qa-lab-worker <<<"$TXN" >/dev/null
docker stop -t 15 "$N-lab" >/dev/null; docker restart -t 15 "$N-redis" >/dev/null
for _ in $(seq 30); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$N-redis")" = healthy ] && break; sleep 1; done
expect "transaction writes survive a broker restart (AOF replay, no CRITICAL)" bash -c "
  [ \"\$(docker exec -e REDISCLI_AUTH='$(pw broker-lab-worker.url)' '$N-redis' redis-cli --no-auth-warning --user qa-lab-worker HGET unacked persist-probe)\" = x ] &&
  ! docker logs '$N-redis' 2>&1 | grep -q 'CRITICAL'"
docker exec -i -e REDISCLI_AUTH="$(pw broker-lab-worker.url)" "$N-redis" redis-cli --no-auth-warning --user qa-lab-worker <<<$'MULTI\nHDEL unacked persist-probe\nZREM unacked_index persist-probe\nRPOP celery\nEXEC\n' >/dev/null
docker start "$N-lab" >/dev/null
for _ in $(seq 30); do [ "$(docker logs "$N-lab" 2>&1 | grep -c ' ready\.')" -ge 3 ] && break; sleep 1; done

echo "== authentication"
expect "unauthenticated PING refused (lab)" bash -c "docker exec '$N-redis' redis-cli PING | grep -q NOAUTH"
expect "unauthenticated PING refused (scanner)" bash -c "docker exec '$N-rscan' redis-cli PING | grep -q NOAUTH"
expect "default user disabled" bash -c "$(declare -f rc pw); S='$S' N='$N'; rc redis default anything PING | grep -qE 'WRONGPASS|disabled'"
for spec in "redis qa-scanner-worker broker-scanner-worker.url" "rscan qa-lab-worker broker-lab-worker.url" \
            "rscan qa-web broker-lab-web.url" "redis qa-web broker-scanner-web.url" "redis qa-lab-worker broker-lab-web.url"; do
  set -- $spec
  expect "cross-broker/wrong credential refused: $2 on $1 with $3" bash -c "$(declare -f rc pw); S='$S' N='$N'; rc $1 $2 $3 PING | grep -q WRONGPASS"
done
expect "lab worker failing auth never becomes ready and does not log the password" bash -c "
  sed 's/@redis-scanner:/@redis:/' '$S/broker-scanner-worker.url' > '$W/wrong.url'; chmod 444 '$W/wrong.url'
  docker run -d --name '$N-badworker' --network '$N' ${HARD[*]} ${APPENV[*]} -e QA_BROKER_URL_FILE=/run/secrets/broker-url \
    -v '$W/wrong.url:/run/secrets/broker-url:ro' --user 65531:65534 '$APP' ${WORKER[*]} -Q scanner >/dev/null
  sleep 8; l=\$(docker logs '$N-badworker' 2>&1)
  ! grep -q ' ready\.' <<<\"\$l\" && grep -qiE 'WRONGPASS|invalid username-password|Authentication' <<<\"\$l\" && ! grep -qF \"\$(sed -E 's#^redis://[^:]+:([^@]+)@.*#\1#' '$S/broker-scanner-worker.url')\" <<<\"\$l\""
docker rm -f "$N-badworker" >/dev/null 2>&1

echo "== unauthorized commands (each must be NOPERM)"
set -f   # komut metinlerindeki `*` dosya adına genişlemesin
deny() { # deny <container> <user> <file> <label> <cmd...>
  local h=$1 u=$2 f=$3 l=$4; shift 4
  # NOPERM (ACL), betik içi ACL hatası veya sunucu düzeyinde kapalı komut (DEBUG/MODULE)
  expect "$u on $h: $l denied" bash -c "$(declare -f rc pw); S='$S' N='$N'; rc $h $u $f \"\$@\" | grep -qE 'NOPERM|ACL failure in script|command not allowed'" _ "$@"
}
for who in "redis qa-web broker-lab-web.url" "redis qa-lab-worker broker-lab-worker.url" "rscan qa-web broker-scanner-web.url" "rscan qa-scanner-worker broker-scanner-worker.url"; do
  set -- $who
  for c in "KEYS *" "FLUSHALL" "FLUSHDB" "CONFIG GET *" "ACL LIST" "ACL SETUSER x on" "DEBUG SLEEP 0" "MODULE LIST" "SHUTDOWN" "SAVE" \
           "BGREWRITEAOF" "MONITOR" "CLIENT LIST" "CLIENT KILL ID 1" "INFO" "SELECT 1" "SUBSCRIBE x" "PSUBSCRIBE *" "PUBLISH x y" \
           "EVAL return 1 0" "MIGRATE x 1 k 0 1" "SET foo bar" "GET foo" "SCAN 0" "OBJECT ENCODING celery" "DUMP celery"; do
    deny "$1" "$2" "$3" "$c" $c
  done
done
deny redis qa-web broker-lab-web.url "producer consuming (BRPOP)" BRPOP celery 1
deny redis qa-web broker-lab-web.url "producer reading unacked" HGETALL unacked
deny redis qa-web broker-lab-web.url "producer touching unacked_index" ZRANGE unacked_index 0 -1
deny redis qa-web broker-lab-web.url "push to a foreign queue key" LPUSH scanner x
deny rscan qa-web broker-scanner-web.url "push to the lab queue key" LPUSH celery x
deny redis qa-lab-worker broker-lab-worker.url "push to a foreign queue key" LPUSH scanner x
deny rscan qa-scanner-worker broker-scanner-worker.url "push to the lab queue key" LPUSH celery x
deny rscan qa-scanner-worker broker-scanner-worker.url "read a foreign hash" HGET other x
SHA=$(rc redis qa-lab-worker broker-lab-worker.url SCRIPT LOAD "return redis.call('flushall')")
deny redis qa-lab-worker broker-lab-worker.url "Lua script calling FLUSHALL" EVALSHA "$SHA" 0
SHA2=$(rc redis qa-lab-worker broker-lab-worker.url SCRIPT LOAD "return redis.call('get', KEYS[1])")
deny redis qa-lab-worker broker-lab-worker.url "Lua script reading a foreign key" EVALSHA "$SHA2" 1 foo
expect "denials are recorded in ACL LOG (observer)" test "$(aclcount redis)" -gt 0

set +f
echo "== secrets never exposed"
ALLPW=$(for f in "$S"/*.url; do pw "$(basename "$f")"; done)
leak=0
for c in "$N-redis" "$N-rscan" "$N-lab" "$N-scan"; do
  meta=$(docker inspect -f '{{json .Config.Cmd}} {{json .Config.Env}} {{json .Config.Healthcheck}} {{json .Config.Entrypoint}}' "$c")
  logs=$(docker logs "$c" 2>&1)
  cmdline=$(docker exec "$c" sh -c 'tr "\0" " " </proc/1/cmdline' 2>/dev/null || true)
  for p in $ALLPW; do
    if grep -qF "$p" <<<"$meta$logs$cmdline"; then leak=1; echo "   leak in $c"; fi
  done
done
expect "no password in container command, environment, healthcheck, PID 1 cmdline or logs" test "$leak" = 0
hist=$(docker history --no-trunc --format '{{.CreatedBy}}' "$APP")
leak=0; for p in $ALLPW; do grep -qF "$p" <<<"$hist" && leak=1; done
expect "no password in runtime image history" test "$leak" = 0
expect "runtime image contains no secrets directory or broker URL file" docker run --rm --network none --entrypoint sh "$APP" -c '! ls /app/secrets 2>/dev/null && ! find / -xdev -name "*.url" -path "*secret*" 2>/dev/null | grep -q .'
expect "committed configuration contains no broker password" bash -c "! grep -rqE 'requirepass|redis://[^:/@]*:[^@\$]+@' '$HERE/compose.selfhost.yaml' '$HERE/deploy/redis'"

echo "== result: $passes passed, $fails failed"
[ "$fails" = 0 ]
