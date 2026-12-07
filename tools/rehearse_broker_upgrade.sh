#!/usr/bin/env bash
# v0.18.1 → v0.18.2 broker (Redis) yükseltme ve geri alma provası. Yalnızca geçici PostgreSQL, Redis,
# ağ ve volume'lar; sentetik veri ve rastgele sentetik parolalar. Production'a dokunmaz.
# Kullanım: tools/rehearse_broker_upgrade.sh <v0.18.1-image> <v0.18.2-runtime-image> <redis-image> <postgres-image> <çıktı-dizini>
#
# Akış: eski yapılandırma (requirepass, ortamda broker URL) + gerçek eski worker → sentetik veri →
# bekleyen iş tespiti ve reddi (kuyruk, unacked, running) → güvenli drain → yedek (PostgreSQL + Redis)
# → eski volume'un bir kopyasında yeniden kullanım denemesi (kanıt) → yeni secret'lar → ACL'li lab broker
# (yeni `redis-lab` volume'u) + ayrı scanner broker (yeni volume) → doğrulamalar → eski sürüme geri alma
# (orijinal parola, dokunulmamış `redis` volume'u) → yedeklerin bağımsız geri yüklenmesi.
set -uo pipefail
OLD="${1:?v0.18.1 image}"; NEW="${2:?v0.18.2 image}"; REDIS="${3:?redis image}"; PG="${4:?postgres image}"; OUT="${5:?output dir}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
N="qa-brkreh-$$-${RANDOM}"
W="$(mktemp -d -t qa-brkreh-XXXXXX)"; S="$W/secrets"; B="$W/backup"
mkdir -p "$OUT" "$B"; chmod 700 "$W"
OLDPW="$(openssl rand -hex 24)"; PGPW="$(openssl rand -hex 16)"; OBS="$(openssl rand -hex 24)"
passes=0; fails=0
log() { echo "[$(date -u +%H:%M:%S)] $*"; }
ok() { echo "PASS $*"; passes=$((passes+1)); }
bad() { echo "FAIL $*"; fails=$((fails+1)); }
expect() { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
mask() { sed -E -e 's#rediss?://[^@ "]*@#redis://<redacted>@#g' -e "s#$OLDPW#<old-redis-password>#g" -e "s#$PGPW#<pg-password>#g"; }
cleanup() {
  if [ "${KEEP:-0}" = 1 ]; then echo "$OBS" > "$W/observer"; echo "kept: $N ($W)"; return; fi
  docker rm -f -v $(docker ps -aq --filter "name=^$N-") >/dev/null 2>&1
  docker volume rm "$N-redis" "$N-redis-lab" "$N-redis-copy" "$N-redis-scanner" "$N-pg" "$N-redis-restore" >/dev/null 2>&1
  docker network rm "$N" >/dev/null 2>&1; rm -rf "$W"
}
trap cleanup EXIT

docker network create --internal "$N" >/dev/null
for v in redis redis-lab redis-copy redis-scanner pg redis-restore; do docker volume create "$N-$v" >/dev/null; done
docker run -d --name "$N-db" --network "$N" --network-alias db -v "$N-pg:/var/lib/postgresql/data" \
  -e POSTGRES_DB=quantumagility -e POSTGRES_USER=quantumagility -e POSTGRES_PASSWORD="$PGPW" "$PG" >/dev/null
for _ in $(seq 60); do docker exec "$N-db" pg_isready -U quantumagility >/dev/null 2>&1 && break; sleep 1; done

# Sentetik ağ politikası (remote authorization snapshot'ları için; 9.9.9.9 global, ağa çıkılmaz)
printf '{"schema":"qa-network-policy-1","protected_networks":[{"network":"172.30.10.0/24","label":"rehearsal"}],"private_networks":[]}\n' > "$W/policy.json"
chmod 644 "$W/policy.json"; chmod 711 "$W"
DBENV=(-e DJANGO_SECRET_KEY=rehearsal -e POSTGRES_PASSWORD="$PGPW" -e QA_DB_HOST=db -e QA_DB_PORT=5432 -e QA_CONTAINER_MODE=1 -e QA_ACTIVE_SCANNER=0
       -e QA_NETWORK_POLICY=/run/qa/network-policy.json -v "$W/policy.json:/run/qa/network-policy.json:ro")
HARD=(--cap-drop ALL --security-opt no-new-privileges:true)
OPS=(-v "$HERE/tools/rehearsal:/rehearsal:ro" -v "$HERE/tools/broker_upgrade_check.py:/ops/broker_upgrade_check.py:ro")
# 0.18.1 yapılandırması: parola redis-server argümanında ve uygulama ortamındaki URL'de (provası yapılan eski durum)
OLDURL="redis://:${OLDPW}@redis:6379/0"
old_redis() { docker run -d --name "$N-redis-old$1" --network "$N" --network-alias redis -v "$2:/data" "$REDIS" redis-server --requirepass "$OLDPW" --appendonly yes >/dev/null; sleep 2; }
old_app() { docker run --rm --network "$N" "${HARD[@]}" "${DBENV[@]}" -e QA_BROKER_URL="$OLDURL" "${OPS[@]}" "$OLD" "$@"; }
old_worker() { docker run -d --name "$N-oldworker$1" --network "$N" "${HARD[@]}" "${DBENV[@]}" -e QA_BROKER_URL="$OLDURL" "$OLD" celery -A quantumweb worker --concurrency=1 --loglevel=INFO -Q celery >/dev/null; }
ready() { for _ in $(seq 60); do docker logs "$1" 2>&1 | grep -q " ready\." && return 0; sleep 1; done; return 1; }
summary() { grep '^SUMMARY ' | tail -1 | sed 's/^SUMMARY //'; }
oldcli() { docker exec -e REDISCLI_AUTH="$OLDPW" "$1" redis-cli --no-auth-warning "${@:2}"; }

log "== A. v0.18.1: password-based broker and real old worker"
old_redis 1 "$N-redis"
old_app python manage.py migrate -v 0 >"$W/migrate-old.log" 2>&1 || { mask <"$W/migrate-old.log" | tail; exit 1; }
old_worker 1; expect "old worker ready (0.18.1, requirepass broker)" ready "$N-oldworker1"
old_app python /rehearsal/broker_steps.py seed >"$W/seed.log" 2>&1
mask <"$W/seed.log" | grep -v '^SUMMARY' | tail -20 > "$OUT/01-seed-log-tail.txt"
SEED=$(summary <"$W/seed.log"); echo "$SEED" > "$OUT/01-seed.json"
expect "synthetic data seeded; lab job completed by the real old worker" python3 -c 'import json,sys; s=json.loads(sys.argv[1]); sys.exit(not(s["counts"]["EvidenceRecord"]>=2 and all(e["verify"] for e in s["evidence"]) and s["jobs"][0]["status"]=="completed"))' "${SEED:-null}"

log "== B. pending work is detected and the upgrade refused"
check_old() { old_app python /ops/broker_upgrade_check.py --queues celery,scanner 2>&1 | grep '^UPGRADE_CHECK' | sed 's/^UPGRADE_CHECK //'; }
expect "check: idle system is safe" bash -c "$(declare -f old_app check_old); $(declare -p N HARD DBENV OLDURL OPS OLD); check_old | grep -q '\"safe\": true'"
docker stop -t 30 "$N-oldworker1" >/dev/null
oldcli "$N-redis-old1" HSET unacked orphan-fixture synthetic >/dev/null
ORPHAN=$(check_old)
expect "check refuses: orphan hash without index" python3 -c 'import json,sys; c=json.loads(sys.argv[1]); assert c["safe"] is False and c["broker"]["unacked"]==0 and c["broker"]["unacked_hash"]==1' "$ORPHAN"
oldcli "$N-redis-old1" HDEL unacked orphan-fixture >/dev/null
old_app python /rehearsal/broker_steps.py enqueue_only >/dev/null 2>&1
C1=$(check_old); echo "$C1" > "$OUT/02-check-queued.json"
expect "check refuses: queued message and queued job" python3 -c 'import json,sys; c=json.loads(sys.argv[1]); sys.exit(not(c["safe"] is False and c["broker"]["queues"]["celery"]==1 and c["jobs"]["queued"]==1))' "${C1:-null}"
old_app python /rehearsal/broker_steps.py take_unacked >/dev/null 2>&1
C2=$(check_old); echo "$C2" > "$OUT/03-check-unacked.json"
expect "check refuses: unacked delivery left by a crashed consumer" python3 -c 'import json,sys; c=json.loads(sys.argv[1]); sys.exit(not(c["safe"] is False and c["broker"]["unacked"]==1 and c["broker"]["queues"]["celery"]==0))' "${C2:-null}"
old_app python /rehearsal/broker_steps.py mark_running >/dev/null 2>&1
C3=$(check_old); echo "$C3" > "$OUT/04-check-running.json"
expect "check refuses: job left running" python3 -c 'import json,sys; c=json.loads(sys.argv[1]); sys.exit(not(c["safe"] is False and c["jobs"]["running"]==1))' "${C3:-null}"
# Eski broker'da `scanner` kuyruğunda bekleyen mesaj (0.18.1 profil): yeni scanner broker'ına taşınmaz, yükseltme reddedilir
oldcli "$N-redis-old1" LPUSH scanner '{"synthetic":"stale scanner message"}' >/dev/null
C4=$(check_old); echo "$C4" > "$OUT/05-check-scanner.json"
expect "check refuses: message in the old scanner queue" python3 -c 'import json,sys; c=json.loads(sys.argv[1]); sys.exit(not(c["safe"] is False and c["broker"]["queues"]["scanner"]==1))' "${C4:-null}"

log "== C. safe drain"
# 1) Eski scanner mesajı: operatör kararıyla silinir (yeni broker'a taşınmaz); içerik kayda geçer
oldcli "$N-redis-old1" LRANGE scanner 0 -1 > "$OUT/06-discarded-scanner-messages.txt"
oldcli "$N-redis-old1" DEL scanner >/dev/null
# 2) Unacked teslimat kuyruğa geri konur (worker durmuşken), 3) running job açıkça kapatılır, 4) worker kuyruğu boşaltır
old_app python /rehearsal/broker_steps.py restore_unacked 2>&1 | grep '^RESTORED' > "$OUT/07-restore.txt"
expect "unacked delivery restored to the queue" grep -q '"after": 0' "$OUT/07-restore.txt"
old_app python /rehearsal/broker_steps.py fail_running 2>&1 | grep '^FAILED_RUNNING' > "$OUT/08-fail-running.txt"
docker start "$N-oldworker1" >/dev/null
for _ in $(seq 120); do C5=$(check_old); grep -q '"safe": true' <<<"$C5" && break; sleep 2; done
echo "$C5" > "$OUT/09-check-drained.json"
expect "drained: queues, unacked and jobs empty → check passes" grep -q '"safe": true' <<<"$C5"
DRAINED=$(old_app python /rehearsal/broker_steps.py summary 2>/dev/null | summary); echo "$DRAINED" > "$OUT/10-drained-summary.json"
expect "queued and restored job ran once (atomic claim): both lab jobs completed, crashed job failed explicitly" python3 -c '
import json,sys; s=json.loads(sys.argv[1]); st=[j["status"] for j in s["jobs"]]
sys.exit(not(st.count("completed")==2 and st.count("failed")==1 and "queued" not in st and "running" not in st))' "${DRAINED:-null}"

log "== D. backup (PostgreSQL + Redis), old stack stopped"
docker stop -t 30 "$N-oldworker1" >/dev/null
FINAL_DRAIN=$(check_old)
expect "final drain after worker shutdown" grep -q '"safe": true' <<<"$FINAL_DRAIN"
grep -q '"safe": true' <<<"$FINAL_DRAIN" || exit 1
docker exec "$N-db" pg_dump -U quantumagility -Fc quantumagility > "$B/db.dump"
# Anahtar listesi worker durduktan sonra alınır (warm shutdown geçici bağlamaları siler)
oldcli "$N-redis-old1" KEYS '*' | sort > "$W/redis-keys-at-backup.txt"; cp "$W/redis-keys-at-backup.txt" "$OUT/11-redis-keys-at-backup.txt"
oldcli "$N-redis-old1" SAVE >/dev/null
docker stop -t 30 "$N-redis-old1" >/dev/null
voldigest() { docker run --rm --entrypoint sh -v "$1:/data:ro" "$REDIS" -c 'cd /data && find . -type f | sort | xargs sha256sum'; }
voldigest "$N-redis" > "$OUT/11b-old-volume-files-at-backup.txt"
docker run --rm --entrypoint sh -v "$N-redis:/data:ro" -v "$B:/backup" "$REDIS" -c 'tar -C /data -cf /backup/redis-data.tar . && chmod 644 /backup/redis-data.tar' 
( cd "$B" && sha256sum db.dump redis-data.tar ) > "$OUT/12-backup-sha256.txt"
expect "backups written (pg_dump custom format, Redis data tar)" test -s "$B/db.dump" -a -s "$B/redis-data.tar"

log "== E. v0.18.2: new secrets, ACL lab broker on a fresh volume, separate scanner broker"
python3 "$HERE/tools/redis_secrets.py" "$S" >/dev/null
for f in redis-lab.acl redis-scanner.acl; do   # yalnızca prova gözlemcisi (ACL LOG / anahtar okuma); üretim ACL'ine girmez
  cp "$S/$f" "$W/$f"; chmod 644 "$W/$f"
  printf 'user qa-rehearsal-observer on #%s resetkeys resetchannels -@all +acl|log +keys +llen +dbsize ~*\n' "$(printf %s "$OBS" | sha256sum | cut -c1-64)" >> "$W/$f"
done
cp "$HERE/deploy/redis/redis.conf" "$W/redis.conf"; chmod 644 "$W/redis.conf"
new_redis() { # <name> <alias> <volume> <acl>
  docker run -d --name "$N-$1" --network "$N" --network-alias "$2" --user 999:1000 --cap-drop ALL --security-opt no-new-privileges:true -v "$3:/data" -v "$W/redis.conf:/usr/local/etc/redis/redis.conf:ro" \
    -v "$W/$4:/run/secrets/redis.acl:ro" --health-cmd 'redis-cli ping 2>&1 | grep -q NOAUTH' --health-interval 1s "$REDIS" redis-server /usr/local/etc/redis/redis.conf >/dev/null
}
obs() { docker exec -e REDISCLI_AUTH="$OBS" "$1" redis-cli --no-auth-warning --user qa-rehearsal-observer "${@:2}"; }
# Kanıt: ACL'li sunucu eski volume'un bir KOPYASINDA başlatılır. Eski AOF'taki MULTI/EXEC blokları yeni ACL ile
# yeniden yürütülemez (yeni kullanıcıların izni olmayan anahtarlar, ör. celeryev bağlaması) → veri kaybı.
docker run --rm --entrypoint sh -v "$N-redis-copy:/data" -v "$B:/backup:ro" "$REDIS" -c 'tar -C /data -xf /backup/redis-data.tar && chown -R 999:1000 /data'
new_redis redis-copy redis-copy "$N-redis-copy" redis-lab.acl; sleep 2
obs "$N-redis-copy" KEYS '*' | sort > "$OUT/13-reuse-experiment-keys.txt"
docker logs "$N-redis-copy" 2>&1 | grep -c 'CRITICAL' > "$OUT/13-reuse-experiment-critical-count.txt"
# Kayıp anahtar olup olmadığı eski AOF'un içeriğine bağlıdır; reddedilen her işlem bir kayıp riskidir
expect "reuse experiment (copy of old volume): AOF replay rejects old transactions → fresh lab volume required" bash -c "
  [ \"\$(cat '$OUT/13-reuse-experiment-critical-count.txt')\" -gt 0 ]"
diff "$W/redis-keys-at-backup.txt" "$OUT/13-reuse-experiment-keys.txt" > "$OUT/13-reuse-experiment-key-diff.txt" && echo "   reuse experiment: final key set identical despite $(cat "$OUT/13-reuse-experiment-critical-count.txt") rejected transactions" || echo "   reuse experiment: keys differ (see 13-reuse-experiment-key-diff.txt)"
docker rm -f "$N-redis-copy" >/dev/null
new_redis redis-new redis "$N-redis-lab" redis-lab.acl
new_redis rscan redis-scanner "$N-redis-scanner" redis-scanner.acl
for _ in $(seq 30); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$N-redis-new")" = healthy ] && break; sleep 1; done
expect "new lab broker healthy on a fresh volume (NOAUTH healthcheck)" test "$(docker inspect -f '{{.State.Health.Status}}' "$N-redis-new")" = healthy
expect "new lab broker starts empty (nothing migrated from the old broker)" test "$(obs "$N-redis-new" DBSIZE)" = 0
expect "scanner broker starts empty on a fresh volume (old scanner messages not migrated)" test "$(obs "$N-rscan" DBSIZE)" = 0
new_app() { # <url-file> [scanner-url-file] -- komut
  local m=(-e QA_BROKER_URL_FILE=/run/secrets/broker-url -v "$S/$1:/run/secrets/broker-url:ro"); shift
  if [ "$1" != "--" ]; then m+=(-e QA_SCANNER_BROKER_URL_FILE=/run/secrets/scanner-broker-url -v "$S/$1:/run/secrets/scanner-broker-url:ro"); shift; fi
  shift
  docker run --rm --network "$N" "${HARD[@]}" "${DBENV[@]}" "${m[@]}" "${OPS[@]}" "$NEW" "$@"
}
docker run --rm --network "$N" "${HARD[@]}" "${DBENV[@]}" -e QA_BROKER_DISABLED=1 "$NEW" python manage.py migrate -v 1 > "$W/migrate-new.log" 2>&1
if grep -q "No migrations to apply" "$W/migrate-new.log"; then
  SCHEMA_CHANGED=0
else
  SCHEMA_CHANGED=1
fi
docker run --rm --network "$N" "${HARD[@]}" "${DBENV[@]}" -e QA_BROKER_DISABLED=1 "$NEW" python manage.py migrate --check || exit 1
ok "new schema migrations complete"
WORKER=(celery -A quantumweb worker --concurrency=1 --loglevel=INFO --without-mingle --without-gossip --without-heartbeat)
docker run -d --name "$N-newworker" --network "$N" "${HARD[@]}" "${DBENV[@]}" -e QA_BROKER_URL_FILE=/run/secrets/broker-url \
  -v "$S/broker-lab-worker.url:/run/secrets/broker-url:ro" "$NEW" "${WORKER[@]}" -Q celery >/dev/null
expect "new lab worker ready (qa-lab-worker ACL identity)" ready "$N-newworker"
AFTER=$(new_app broker-lab-web.url broker-scanner-web.url -- python /rehearsal/broker_steps.py summary 2>/dev/null | summary); echo "$AFTER" > "$OUT/14-after-upgrade-summary.json"
expect "existing jobs and evidence intact after upgrade (same hashes, verify true)" python3 -c '
import json,sys; a,b=json.loads(sys.argv[1]),json.loads(sys.argv[2])
sys.exit(not(a["evidence"]==b["evidence"] and a["jobs"]==b["jobs"] and a["counts"]==b["counts"] and all(e["verify"] for e in b["evidence"])))' "${DRAINED:-null}" "${AFTER:-null}"
new_app broker-lab-web.url broker-scanner-web.url -- python /rehearsal/broker_steps.py lab_job > "$W/newjob.log" 2>&1
expect "new lab job executed through the ACL broker by the new worker" grep -q '"status": "completed"' <(grep '^LABJOB' "$W/newjob.log")
expect "scanner disabled by default: QA_ACTIVE_SCANNER off, remote authorization not permitted" python3 -c '
import json,sys; s=json.loads(sys.argv[1]); sys.exit(not(s["active_scanner"] is False and s["remote_permits"] and not any(s["remote_permits"].values())))' "${AFTER:-null}"
expect "effective default compose: no scanner, probe or redis-scanner; QA_ACTIVE_SCANNER=0" bash -c "printf 'DJANGO_SECRET_KEY=x\nPOSTGRES_PASSWORD=x\n' > '$W/cfg.env'; docker compose --env-file '$W/cfg.env' -f '$HERE/compose.selfhost.yaml' config --format json | python3 '$HERE/tools/check_compose_scanner_off.py'"
expect "new worker check passes with the consumer identity" bash -c "$(declare -f new_app); $(declare -p N HARD DBENV S OPS NEW); new_app broker-lab-worker.url -- python /ops/broker_upgrade_check.py --queues celery 2>&1 | grep -q '\"safe\": true'"
aclzero() {
  docker exec -e REDISCLI_AUTH="$OBS" "$1" redis-cli --no-auth-warning --user qa-rehearsal-observer ACL LOG | paste -sd' ' | sed 's/ count /\ncount /g' | sed -E 's/client-info .*//' > "$OUT/acl-log-${1#$N-}.txt"
  [ "$(docker exec -e REDISCLI_AUTH="$OBS" "$1" redis-cli --no-auth-warning --user qa-rehearsal-observer ACL LOG | grep -cx reason)" = 0 ]; }
expect "no ACL denials from real upgrade operations (lab broker: drain check, worker, producer)" aclzero "$N-redis-new"
# Ayrı scanner broker (yalnızca bu izole provada): yetkisiz sentetik remote job scanner-worker tarafından reddedilir
docker run -d --name "$N-scanworker" --network "$N" "${HARD[@]}" "${DBENV[@]}" -e QA_SCANNER_WORKER=1 -e QA_BROKER_URL_FILE=/run/secrets/broker-url \
  -v "$S/broker-scanner-worker.url:/run/secrets/broker-url:ro" --user 65531:65534 "$NEW" "${WORKER[@]}" -Q scanner >/dev/null
ready "$N-scanworker"
new_app broker-lab-web.url broker-scanner-web.url -- python /rehearsal/broker_steps.py remote_publish > "$W/remote.log" 2>&1
expect "remote job travels only via the scanner broker and fails closed (no authorization)" bash -c "grep '^REMOTE' '$W/remote.log' | grep -q 'Authorization missing' && [ \$(docker logs '$N-newworker' 2>&1 | grep -c 'execute_job.*received') = 1 ]"
docker stop -t 15 "$N-scanworker" >/dev/null
expect "no ACL denials on the scanner broker (producer + scanner worker)" aclzero "$N-rscan"

# Yeni lab broker'ı yeniden başlatılır: AOF'taki işlemler (worker'ın unacked defteri dahil) hatasız yüklenmeli
docker restart -t 15 "$N-redis-new" >/dev/null
for _ in $(seq 30); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$N-redis-new")" = healthy ] && break; sleep 1; done
expect "new lab broker restart: AOF replays without errors (no CRITICAL)" bash -c "! docker logs '$N-redis-new' 2>&1 | grep -q CRITICAL"
new_app broker-lab-web.url broker-scanner-web.url -- python /rehearsal/broker_steps.py lab_job > "$W/newjob2.log" 2>&1
expect "lab job after broker restart completes (worker reconnected)" grep -q '"status": "completed"' <(grep '^LABJOB' "$W/newjob2.log")

log "== F. old credentials and isolation on the new brokers"
expect "old password rejected by new lab broker (default user disabled)" bash -c "docker exec -e REDISCLI_AUTH='$OLDPW' '$N-redis-new' redis-cli --no-auth-warning PING 2>&1 | grep -qE 'WRONGPASS|disabled'"
expect "old password rejected by new scanner broker" bash -c "docker exec -e REDISCLI_AUTH='$OLDPW' '$N-rscan' redis-cli --no-auth-warning PING 2>&1 | grep -qE 'WRONGPASS|disabled'"
docker run -d --name "$N-oldworker-vs-new" --network "$N" "${HARD[@]}" "${DBENV[@]}" -e QA_BROKER_URL="$OLDURL" "$OLD" celery -A quantumweb worker --concurrency=1 -Q celery >/dev/null
sleep 10
expect "old worker with old credentials cannot connect to the new broker" bash -c "! docker logs '$N-oldworker-vs-new' 2>&1 | grep -q ' ready\.'"
docker rm -f "$N-oldworker-vs-new" >/dev/null
xcred() { docker exec -e REDISCLI_AUTH="$(sed -E 's#^redis://[^:]+:([^@]+)@.*#\1#' "$S/$3")" "$N-$1" redis-cli --no-auth-warning --user "$2" PING 2>&1; }
expect "lab worker identity refused by scanner broker" bash -c "$(declare -f xcred); $(declare -p N S); xcred rscan qa-lab-worker broker-lab-worker.url | grep -q WRONGPASS"
expect "scanner worker identity refused by lab broker" bash -c "$(declare -f xcred); $(declare -p N S); xcred redis-new qa-scanner-worker broker-scanner-worker.url | grep -q WRONGPASS"
expect "producer cannot consume on lab broker (NOPERM)" bash -c "docker exec -e REDISCLI_AUTH=\"\$(sed -E 's#^redis://[^:]+:([^@]+)@.*#\1#' '$S/broker-lab-web.url')\" '$N-redis-new' redis-cli --no-auth-warning --user qa-web BRPOP celery 1 2>&1 | grep -q NOPERM"
leak=0
for c in "$N-redis-new" "$N-rscan" "$N-newworker"; do
  meta="$(docker inspect -f '{{json .Config.Cmd}}{{json .Config.Env}}{{json .Config.Healthcheck}}' "$c")$(docker logs "$c" 2>&1)"
  for f in "$S"/*.url; do grep -qF "$(sed -E 's#^redis://[^:]+:([^@]+)@.*#\1#' "$f")" <<<"$meta" && leak=1; done
done
expect "new broker passwords absent from container command, env, healthcheck and logs" test "$leak" = 0
NEWSTATE=$(new_app broker-lab-web.url broker-scanner-web.url -- python /rehearsal/broker_steps.py summary 2>/dev/null | summary); echo "$NEWSTATE" > "$OUT/15-before-rollback-summary.json"

log "== G. rollback to v0.18.1 (original password, untouched original volume)"
for _ in $(seq 30); do new_app broker-lab-worker.url -- python /ops/broker_upgrade_check.py --queues celery 2>&1 | grep -q '"safe": true' && break; sleep 2; done
expect "pre-rollback check on the new broker: drained" bash -c "$(declare -f new_app); $(declare -p N HARD DBENV S OPS NEW); new_app broker-lab-worker.url -- python /ops/broker_upgrade_check.py --queues celery 2>&1 | grep -q '\"safe\": true'"
docker stop -t 30 "$N-newworker" >/dev/null
FINAL_ROLLBACK=$(new_app broker-lab-worker.url -- python /ops/broker_upgrade_check.py --queues celery 2>&1 | grep '^UPGRADE_CHECK')
expect "final rollback drain after worker shutdown" grep -q '"safe": true' <<<"$FINAL_ROLLBACK"
grep -q '"safe": true' <<<"$FINAL_ROLLBACK" || exit 1
docker stop -t 30 "$N-redis-new" "$N-rscan" >/dev/null
voldigest "$N-redis" > "$W/old-volume-before-rollback.txt"
expect "old \`redis\` volume untouched during the upgrade (file digests identical to backup time)" diff -q "$OUT/11b-old-volume-files-at-backup.txt" "$W/old-volume-before-rollback.txt"
if [ "$SCHEMA_CHANGED" = 1 ]; then
  docker run --rm --network "$N" "${HARD[@]}" "${DBENV[@]}" -e QA_BROKER_DISABLED=1 "$NEW" python manage.py migrate scans 0011 --noinput > "$W/migrate-rollback.log" 2>&1 || { mask < "$W/migrate-rollback.log" | tail -20; exit 1; }
  old_app python manage.py migrate --check || exit 1
  ok "schema reversed to old migration head"
fi
old_redis 2 "$N-redis"
old_worker 2; expect "old worker ready again with the original credentials" ready "$N-oldworker2"
old_app python /rehearsal/broker_steps.py lab_job > "$W/rollback-job.log" 2>&1
expect "old worker processes a new synthetic lab job after rollback" grep -q '"status": "completed"' <(grep '^LABJOB' "$W/rollback-job.log")
RB=$(summary <"$W/rollback-job.log"); echo "$RB" > "$OUT/16-after-rollback-summary.json"
expect "evidence identical and verifiable before and after rollback" python3 -c '
import json,sys; a,b=json.loads(sys.argv[1]),json.loads(sys.argv[2])
sys.exit(not(b["evidence"][:len(a["evidence"])]==a["evidence"] and len(b["evidence"])==len(a["evidence"])+1 and all(e["verify"] for e in b["evidence"]) and b["jobs"][:len(a["jobs"])]==a["jobs"] and json.loads(sys.argv[3])["migration_head"]==b["migration_head"]))' "${NEWSTATE:-null}" "${RB:-null}" "${SEED:-null}"
docker stop -t 30 "$N-oldworker2" "$N-redis-old2" >/dev/null

log "== H. independent backup restoration"
docker volume create "$N-redis-restore" >/dev/null
docker run --rm --entrypoint sh -v "$N-redis-restore:/data" -v "$B:/backup:ro" "$REDIS" -c 'tar -C /data -xf /backup/redis-data.tar && chown -R 999:1000 /data' 
docker run -d --name "$N-redis-restored" --network "$N" -v "$N-redis-restore:/data" "$REDIS" redis-server --requirepass "$OLDPW" --appendonly yes >/dev/null; sleep 2
oldcli "$N-redis-restored" KEYS '*' | sort > "$W/restored-keys.txt"
expect "Redis backup restores to the backup-time key set" diff -q "$W/redis-keys-at-backup.txt" "$W/restored-keys.txt"
docker run -d --name "$N-db2" --network "$N" -e POSTGRES_DB=quantumagility -e POSTGRES_USER=quantumagility -e POSTGRES_PASSWORD="$PGPW" "$PG" >/dev/null
for _ in $(seq 60); do docker exec "$N-db2" pg_isready -U quantumagility -d quantumagility >/dev/null 2>&1 && break; sleep 1; done; sleep 2
docker exec -i "$N-db2" pg_restore -U quantumagility -d quantumagility --no-owner < "$B/db.dump" > "$W/pg_restore.log" 2>&1
RS=$(docker run --rm --network "$N" "${HARD[@]}" -e DJANGO_SECRET_KEY=rehearsal -e POSTGRES_PASSWORD="$PGPW" -e QA_DB_HOST="$N-db2" -e QA_DB_PORT=5432 \
     -e QA_BROKER_URL=memory:// "${OPS[@]}" "$OLD" python /rehearsal/broker_steps.py summary 2>/dev/null | summary); echo "$RS" > "$OUT/17-restored-db-summary.json"
expect "PostgreSQL backup restores independently: same jobs, evidence hashes, verify true (v0.18.1 code)" python3 -c '
import json,sys; a,b=json.loads(sys.argv[1]),json.loads(sys.argv[2])
sys.exit(not(a["evidence"]==b["evidence"] and a["jobs"]==b["jobs"] and a["counts"]==b["counts"] and all(e["verify"] for e in b["evidence"])))' "${DRAINED:-null}" "${RS:-null}"

# Prova günlükleri yalnızca maskelenmiş olarak saklanır
for c in oldworker1 newworker; do docker logs "$N-$c" 2>&1 | mask > "$OUT/log-$c.txt"; done
grep -qF "$OLDPW" "$OUT"/* && bad "old password found in saved outputs" || ok "saved outputs contain no synthetic password"
echo "== result: $passes passed, $fails failed" | tee "$OUT/result.txt"
[ "$fails" = 0 ]
