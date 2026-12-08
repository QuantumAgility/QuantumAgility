#!/usr/bin/env bash
# Credential-free probe gerçek entegrasyon testleri (izole, sentetik fixture ortamı).
#
# Kullanım: tools/probe_integration.sh <test-image> <probe-image> <sshd-test-image>
# Yalnızca bu script'in oluşturduğu, ${N} önekli container, network ve volume'ları kullanır ve
# çıkışta hepsini siler. Production servislerine, ağlarına veya volume'larına dokunmaz.
# Not: Docker internal network ayrımı kernel seviyesinde host izolasyonu KANITI değildir.
set -uo pipefail
TEST_IMAGE=${1:?test image}; PROBE_IMAGE=${2:?probe image}; SSH_IMAGE=${3:?sshd test image}
N=qa-probe-it-$$
HERE=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d -t qa-probe-it-XXXXXX)
chmod 755 "$WORK"
fails=0; passes=0
pass() { passes=$((passes+1)); echo "PASS $*"; }
fail() { fails=$((fails+1)); echo "FAIL $*"; }
expect() { local name=$1; shift; if "$@" >/dev/null 2>&1; then pass "$name"; else fail "$name"; fi; }

cleanup() {
  docker ps -aq --filter "name=^${N}-" | xargs -r docker rm -f -v >/dev/null 2>&1
  docker volume ls -q --filter "name=^${N}-" | xargs -r docker volume rm >/dev/null 2>&1
  docker network ls -q --filter "name=^${N}-" | xargs -r docker network rm >/dev/null 2>&1
  rm -rf "$WORK"
}
trap cleanup EXIT

json_get() { python3 -c 'import json,sys; d=json.loads(sys.argv[1]); 
for k in sys.argv[2].split("."): d=d[k] if not isinstance(d,list) else d[int(k)]
print(json.dumps(d) if not isinstance(d,str) else d)' "$1" "$2" 2>/dev/null; }

echo "== setup"
docker network create --internal "$N-fx" >/dev/null
docker network create --internal "$N-backend" >/dev/null
FX_NET=$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$N-fx")
BK_NET=$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$N-backend")
docker volume create "$N-sock" >/dev/null; docker volume create "$N-state" >/dev/null
# Socket ve replay dizinleri açık sahiplik ve izinle hazırlanır (root yalnızca bu hazırlık için)
prep_volumes() { docker run --rm --user 0 --network none -v "$N-sock:/s" -v "$N-state:/r" --entrypoint sh "$PROBE_IMAGE" -c \
  "chown 65533:65532 /s && chmod 0750 /s && chown 65533:65532 /r && chmod 0700 /r"; }
prep_volumes
cat > "$WORK/policy.json" <<EOF
{"schema":"qa-network-policy-1","comment":"synthetic probe integration policy",
 "protected_networks":[{"network":"$BK_NET","label":"backend fixture"}],
 "private_networks":["$FX_NET"]}
EOF
python3 - "$WORK/policy.json" "$WORK/policy-other.json" <<'EOF'
import json,sys
d=json.load(open(sys.argv[1])); d["comment"]="different digest"; json.dump(d,open(sys.argv[2],"w"))
EOF
chmod 644 "$WORK"/policy*.json
cp "$HERE/tools/probe_client_check.py" "$WORK/client.py"; chmod 644 "$WORK/client.py"

HARDEN=(--read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m --cap-drop ALL --security-opt no-new-privileges)
# TLS fixture: sentetik sertifika, hibrit ve klasik gruplar
docker run -d --name "$N-tls" --network "$N-fx" --user 65534:65534 "${HARDEN[@]}" --entrypoint sh "$TEST_IMAGE" -c \
  'cd /tmp && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=tls.fixture.example \
   -addext subjectAltName=DNS:tls.fixture.example -days 1 -keyout k.pem -out c.pem 2>/dev/null && \
   exec openssl s_server -accept 8443 -cert c.pem -key k.pem -www -groups X25519MLKEM768:X25519:P-256 -quiet' >/dev/null
# Asılı kalan fixture: TCP kabul eder, TLS el sıkışmasını hiç tamamlamaz
docker run -d --name "$N-hang" --network "$N-fx" --user 65534:65534 "${HARDEN[@]}" --entrypoint python "$TEST_IMAGE" -c \
  'import socket,threading,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("0.0.0.0",9443)); s.listen(64)
while True:
    c,_=s.accept(); threading.Thread(target=lambda c=c: time.sleep(600),daemon=True).start()' >/dev/null
# SSH fixture: root olmayan sshd, sentetik host key
docker run -d --name "$N-ssh" --network "$N-fx" --user 65534:65534 "${HARDEN[@]}" --entrypoint sh "$SSH_IMAGE" -c \
  'cd /tmp && ssh-keygen -q -t ed25519 -N "" -C fixture -f host && ssh-keygen -q -t ed25519 -N "" -C other -f other && \
   printf "Port 2222\nListenAddress 0.0.0.0\nHostKey /tmp/host\nPidFile /tmp/sshd.pid\nStrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication no\nPermitRootLogin no\n" > cfg && \
   exec /usr/sbin/sshd -D -f /tmp/cfg -E /tmp/sshd.log' >/dev/null
# Backend fixture: probe'un bağlı OLMAMASI gereken ağda bir servis
docker run -d --name "$N-backend-svc" --network "$N-backend" --user 65534:65534 "${HARDEN[@]}" --entrypoint python "$TEST_IMAGE" -m http.server 8080 --bind 0.0.0.0 >/dev/null

ip_of() { docker inspect -f "{{(index .NetworkSettings.Networks \"$2\").IPAddress}}" "$1"; }
TLS_IP=$(ip_of "$N-tls" "$N-fx"); HANG_IP=$(ip_of "$N-hang" "$N-fx"); SSH_IP=$(ip_of "$N-ssh" "$N-fx"); BK_IP=$(ip_of "$N-backend-svc" "$N-backend")
for _ in $(seq 1 30); do docker exec "$N-ssh" test -s /tmp/host.pub 2>/dev/null && docker exec "$N-ssh" test -s /tmp/sshd.pid 2>/dev/null && break; sleep 1; done
HOST_KEY=$(docker exec "$N-ssh" cat /tmp/host.pub); OTHER_KEY=$(docker exec "$N-ssh" cat /tmp/other.pub)

start_probe() {
  docker run -d --name "$N-probe" --network "$N-fx" --user 65533:65532 "${HARDEN[@]}" --pids-limit 32 --memory 256m \
    -e QA_PROBE_BUDGET_SECONDS=20 -e QA_PROBE_KERNEL_GATE="${GATE:-fixture-disabled}" -v "$N-sock:/run/qa-probe" -v "$N-state:/var/lib/qa-probe" \
    -v "$WORK/policy.json:/etc/qa/network-policy.json:ro" "$PROBE_IMAGE" >/dev/null
}
wait_ready() { for _ in $(seq 1 40); do docker logs "$N-probe" 2>&1 | grep -q "probe ready" && return 0; [ "$(docker inspect -f '{{.State.Running}}' "$N-probe")" = true ] || return 1; sleep 0.25; done; return 1; }
start_probe
expect "probe started (dir 0750 65533:65532, journal dir 0700)" wait_ready

# Worker istemcisi: ayrı UID 65531, ek grup 65532, ağ yok, socket read-only
client() { # $@: -e VAR=... listesi; ek docker seçenekleri USER/GROUP ile
  docker run --rm --network none --user "${CLIENT_USER:-65531:65534}" ${CLIENT_GROUP---group-add 65532} "${HARDEN[@]}" \
    -v "$N-sock:/run/qa-probe:ro" -v "$WORK/policy.json:/etc/qa/policy.json:ro" -v "$WORK/policy-other.json:/etc/qa/policy-other.json:ro" \
    -v "$WORK/client.py:/check/client.py:ro" "$@" --entrypoint python "$TEST_IMAGE" /check/client.py
}
frame_hex() { python3 -c 'import struct,sys; d=sys.argv[1].encode("latin-1").decode("unicode_escape").encode("latin-1"); print((struct.pack("!I",len(d))+d).hex())' "$1"; }

echo "== 1. real TLS handshake through IPC"
R=$(client -e CASE=probe -e JOB=1001 -e IP="$TLS_IP" -e PORT=8443 -e SNI=tls.fixture.example); echo "   $R"
expect "TLS: validated report" test "$(json_get "$R" ok)" = true
expect "TLS: hybrid X25519MLKEM768 verified" test "$(json_get "$R" summary.groups.X25519MLKEM768)" = verified
expect "TLS: SNI sent as requested" test "$(json_get "$R" summary.sni.server_name)" = tls.fixture.example
expect "TLS: kernel_enforcement not_verified" test "$(json_get "$R" kernel_enforcement)" = not_verified

echo "== 2/3. real SSH handshake with pinned and wrong host key"
R=$(client -e CASE=probe -e MODE=ssh -e JOB=1002 -e IP="$SSH_IP" -e PORT=2222 -e KEY="$HOST_KEY"); echo "   $R"
expect "SSH: pinned key verified" test "$(json_get "$R" summary.host_key_status)" = verified
expect "SSH: hybrid KEX completed" test "$(json_get "$R" summary.status)" = hybrid_verified
R=$(client -e CASE=probe -e MODE=ssh -e JOB=1003 -e IP="$SSH_IP" -e PORT=2222 -e KEY="$OTHER_KEY"); echo "   $R"
expect "SSH: wrong key rejected (mismatch, not verified)" test "$(json_get "$R" summary.host_key_status)/$(json_get "$R" summary.host_key_verified)" = mismatch/false

echo "== 4. policy digest mismatch"
R=$(client -e CASE=probe -e JOB=1004 -e IP="$TLS_IP" -e PORT=8443 -e POLICY=/etc/qa/policy-other.json); echo "   $R"
expect "policy digest mismatch → policy_mismatch" test "$(json_get "$R" code)" = policy_mismatch

echo "== 5/6/7. malformed JSON, duplicate keys, invalid UTF-8, overflow"
for item in 'duplicate key|{"job_id":1,"job_id":2}' 'malformed|{"job_id":' 'invalid utf-8|\xff\xfe' 'nan|{"job_id":NaN}'; do
  name=${item%%|*}; body=${item#*|}
  R=$(client -e CASE=raw -e RAW_HEX="$(frame_hex "$body")")
  expect "$name → invalid_frame" test "$(json_get "$R" reply.error)" = invalid_frame
done
R=$(client -e CASE=raw -e RAW_HEX="$(python3 -c 'import struct; print(struct.pack("!I",16385).hex()+"7b"*16385)')")
expect "request overflow (16 KiB + 1) → invalid_frame" test "$(json_get "$R" reply.error)" = invalid_frame
R=$(client -e CASE=probe -e JOB=1005 -e IP="$TLS_IP" -e PORT=8443)
expect "probe still serves after bad frames" test "$(json_get "$R" ok)" = true

echo "== 8/9. IPC timeout, probe subprocess deadline and cleanup"
R=$(client -e CASE=raw -e RAW_HEX=00); echo "   $R"
expect "incomplete frame → probe answers invalid_frame within 5 s" test "$(json_get "$R" reply.error)" = invalid_frame
client -e CASE=probe -e JOB=1006 -e IP="$HANG_IP" -e PORT=9443 > "$WORK/hang.json" &
HANG_PID=$!
sleep 2
R=$(client -e CASE=probe -e JOB=1007 -e IP="$TLS_IP" -e PORT=8443 -e TIMEOUT=3); echo "   worker timeout while probe busy: $R"
expect "worker IPC timeout raises TimeoutError" test "$(json_get "$R" error)" = TimeoutError
expect "worker gave up within ~3 s" python3 -c "import sys; sys.exit(float('$(json_get "$R" elapsed_s)')>5)"
wait $HANG_PID; R=$(cat "$WORK/hang.json"); echo "   $R"
expect "hanging target: probe returns within budget (20 s)" python3 -c "import sys; sys.exit(float('$(json_get "$R" elapsed_s)')>24)"
expect "hanging target: no group verified" test "$(json_get "$R" summary.groups.X25519MLKEM768)" != verified
sleep 1
expect "no openssl/ssh process left in probe" bash -c "! docker top '$N-probe' -eo comm | grep -E -q '^(openssl|ssh)$'"
expect "request of departed worker not executed (outcome=peer_gone)" bash -c "docker logs '$N-probe' 2>&1 | grep -q 'outcome=peer_gone'"
R=$(client -e CASE=probe -e JOB=1007 -e IP="$TLS_IP" -e PORT=8443)
expect "job id of departed worker was not burned" test "$(json_get "$R" ok)" = true

echo "== 10. unauthorized socket access"
R=$(CLIENT_USER=65534:65534 CLIENT_GROUP= client -e CASE=connect -e JOB=1100 -e IP="$TLS_IP" -e PORT=8443); echo "   web-like 65534 without socket group: $R"
expect "uid 65534 without group: connect denied (PermissionError)" test "$(json_get "$R" error)" = PermissionError
R=$(CLIENT_USER=65534:65534 client -e CASE=connect -e JOB=1101 -e IP="$TLS_IP" -e PORT=8443); echo "   65534 with socket group: $R"
expect "uid 65534 with group: probe drops peer (no reply)" test "$(json_get "$R" ok)" = false
R=$(CLIENT_USER=0:0 client -e CASE=connect -e JOB=1102 -e IP="$TLS_IP" -e PORT=8443); echo "   root client: $R"
expect "root client: probe drops peer (no reply)" test "$(json_get "$R" ok)" = false
expect "unauthorized peers logged as unauthorized_peer (x2)" test "$(docker logs "$N-probe" 2>&1 | grep -c 'outcome=unauthorized_peer')" -ge 2
R=$(client -e CASE=probe -e JOB=1101 -e IP="$TLS_IP" -e PORT=8443)
expect "unauthorized attempt did not burn job id 1101" test "$(json_get "$R" ok)" = true
expect "worker socket mount is read-only" bash -c "docker run --rm --network none --user 65531:65534 --group-add 65532 ${HARDEN[*]} -v '$N-sock:/run/qa-probe:ro' --entrypoint sh '$TEST_IMAGE' -c 'grep -q \" /run/qa-probe ro,\" /proc/self/mountinfo && ! touch /run/qa-probe/x 2>/dev/null'"

echo "== 11. duplicate, concurrent and post-restart replay"
R=$(client -e CASE=probe -e JOB=1001 -e IP="$TLS_IP" -e PORT=8443)
expect "duplicate job 1001 → replayed_job" test "$(json_get "$R" code)" = replayed_job
client -e CASE=probe -e JOB=1200 -e IP="$TLS_IP" -e PORT=8443 > "$WORK/c1.json" & a=$!
client -e CASE=probe -e JOB=1200 -e IP="$TLS_IP" -e PORT=8443 > "$WORK/c2.json" & b=$!
client -e CASE=probe -e JOB=1201 -e IP="$TLS_IP" -e PORT=8443 > "$WORK/c3.json" & c=$!
wait $a $b $c
oks=$(cat "$WORK/c1.json" "$WORK/c2.json" | grep -c '"ok": true'); reps=$(cat "$WORK/c1.json" "$WORK/c2.json" | grep -c '"code": "replayed_job"')
expect "concurrent same job id: exactly one ok, one replayed" test "$oks/$reps" = 1/1
expect "concurrent distinct job id served" grep -q '"ok": true' "$WORK/c3.json"
docker restart -t 5 "$N-probe" >/dev/null
expect "probe restarts over its own stale socket" wait_ready
R=$(client -e CASE=probe -e JOB=1001 -e IP="$TLS_IP" -e PORT=8443)
expect "after restart: job 1001 still replayed_job (durable journal)" test "$(json_get "$R" code)" = replayed_job
R=$(client -e CASE=probe -e JOB=1300 -e IP="$TLS_IP" -e PORT=8443)
expect "after restart: new job id accepted" test "$(json_get "$R" ok)" = true

echo "== socket replacement, symlink and directory mode"
docker stop -t 5 "$N-probe" >/dev/null
docker run --rm --user 0 --network none -v "$N-sock:/s" --entrypoint sh "$PROBE_IMAGE" -c 'rm -f /s/probe.sock && ln -s /etc/passwd /s/probe.sock'
docker start "$N-probe" >/dev/null; sleep 3
expect "symlink at socket path: probe refuses to start" test "$(docker inspect -f '{{.State.Running}}' "$N-probe")" = false
expect "symlink left untouched" docker run --rm --user 0 --network none -v "$N-sock:/s" --entrypoint test "$PROBE_IMAGE" -L /s/probe.sock
docker run --rm --user 0 --network none -v "$N-sock:/s" --entrypoint sh "$PROBE_IMAGE" -c 'rm -f /s/probe.sock && chmod 0770 /s'
docker start "$N-probe" >/dev/null; sleep 3
expect "group-writable socket dir: probe refuses to start" test "$(docker inspect -f '{{.State.Running}}' "$N-probe")" = false
prep_volumes
# Saldırgan socket'i (root'a ait) dinlerken worker bağlanmadan reddeder
docker run -d --name "$N-fake" --user 0 --network none -v "$N-sock:/s" --entrypoint python "$PROBE_IMAGE" -c \
  'import socket,os,time; s=socket.socket(socket.AF_UNIX); s.bind("/s/probe.sock"); os.chmod("/s/probe.sock",0o666); s.listen(1); time.sleep(600)' >/dev/null
sleep 2
R=$(client -e CASE=probe -e JOB=1400 -e IP="$TLS_IP" -e PORT=8443); echo "   $R"
expect "foreign-owned socket: worker refuses before connect" test "$(json_get "$R" error)" = PermissionError
docker run --rm --user 0 --network none -v "$N-sock:/s" --entrypoint chown "$PROBE_IMAGE" 65533 /s/probe.sock
R=$(client -e CASE=probe -e JOB=1401 -e IP="$TLS_IP" -e PORT=8443); echo "   $R"
expect "socket chowned to probe uid but peer is root: SO_PEERCRED rejects" test "$(json_get "$R" msg)" = "unexpected probe peer"
docker rm -f -v "$N-fake" >/dev/null
docker run --rm --user 0 --network none -v "$N-sock:/s" --entrypoint rm "$PROBE_IMAGE" -f /s/probe.sock
docker start "$N-probe" >/dev/null
expect "probe starts again after cleanup" wait_ready

echo "== kernel gate (default: required)"
docker rm -f -v "$N-probe" >/dev/null
GATE=required start_probe
expect "probe with required gate starts" wait_ready
R=$(client -e CASE=probe -e JOB=1450 -e IP="$TLS_IP" -e PORT=8443)
expect "without netns marker and helper status: kernel_gate" test "$(json_get "$R" code)" = kernel_gate
R=$(client -e CASE=probe -e JOB=1450 -e IP="$TLS_IP" -e PORT=8443)
expect "kernel_gate rejection does not burn the job id" test "$(json_get "$R" code)" = kernel_gate
docker rm -f -v "$N-probe" >/dev/null
start_probe
expect "probe (fixture gate) restarted" wait_ready

echo "== 12. no production credentials in probe"
ENVK=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$N-probe" | cut -d= -f1 | sort | tr '\n' ' '); echo "   probe env keys: $ENVK"
expect "probe env has no secret/database/broker variables" bash -c "! echo '$ENVK' | grep -E -q 'SECRET|PASSWORD|BROKER|REDIS|POSTGRES|DJANGO|QA_DB'"
expect "probe image has no Django, Celery, Redis or PostgreSQL client" docker run --rm --network none --entrypoint python "$PROBE_IMAGE" -c \
  'import importlib.util,sys; sys.exit(any(importlib.util.find_spec(m) for m in ("django","celery","kombu","redis","psycopg","psycopg2")))'
expect "probe image packages are only the hash-locked crypto set" docker run --rm --network none --entrypoint python "$PROBE_IMAGE" -c 'from importlib.metadata import distributions; import sys; actual=sorted((d.metadata["Name"].lower(),d.version) for d in distributions()); sys.exit(actual != [("cffi","2.1.1"),("cryptography","51.0.1"),("pycparser","3.12")])'
expect "probe mounts: socket, state, policy (ro) only" bash -c "test \"\$(docker inspect -f '{{range .Mounts}}{{.Destination}}:{{.RW}} {{end}}' '$N-probe' | tr ' ' '\n' | sort | tr '\n' ' ')\" = ' /etc/qa/network-policy.json:false /run/qa-probe:true /var/lib/qa-probe:true '"
expect "probe runs as 65533:65532 with no capabilities" bash -c "docker exec '$N-probe' sh -c 'test \$(id -u):\$(id -g) = 65533:65532 && grep -q \"^CapEff:	0000000000000000\" /proc/1/status'"
expect "probe app files are root-owned and not writable by probe" docker exec "$N-probe" sh -c '! touch /app/probe_service.py 2>/dev/null && test "$(stat -c %u /app/probe_service.py)" = 0'

echo "== 13. probe is not attached to the backend network"
expect "probe networks = fixture only" test "$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$N-probe")" = "$N-fx "
expect "positive control: backend client reaches backend fixture" docker run --rm --network "$N-backend" --entrypoint python "$TEST_IMAGE" -c \
  "import socket; socket.create_connection(('$BK_IP',8080),timeout=3).close()"
expect "probe cannot open TCP to backend fixture" docker exec "$N-probe" python -c \
  "import socket,sys
try: socket.create_connection(('$BK_IP',8080),timeout=3).close(); sys.exit(1)
except OSError: sys.exit(0)"
R=$(client -e CASE=probe -e JOB=1500 -e IP="$BK_IP" -e PORT=8080 -e PRIVATE=0 -e CLASS=protected)
expect "probe policy denies backend fixture target (target_denied/invalid)" bash -c "echo '$R' | grep -q -E '\"code\": \"(target_denied|invalid_request)\"|\"error\": \"(TargetDenied|ValueError)\"'"

echo "== 14. production compose: scanner off in effective config"
cat > "$WORK/synthetic.env" <<'EOF'
DJANGO_SECRET_KEY=synthetic-only
POSTGRES_PASSWORD=synthetic-only
QA_REDIS_PASSWORD=synthetic-only
QA_BIND_IP=127.0.0.1
QA_EXTRA_HOSTS=
EOF
DC=(docker compose -p "$N-cfg" --env-file "$WORK/synthetic.env" -f "$HERE/compose.selfhost.yaml" -f "$HERE/compose.https.yaml")
expect "effective config: scanner absent, QA_ACTIVE_SCANNER=0" bash -c "QA_TLS_HOST=127.0.0.1 QA_ACTIVE_SCANNER=1 ${DC[*]} config --format json | python3 '$HERE/tools/check_compose_scanner_off.py'"
PROFILED=$(QA_TLS_HOST=127.0.0.1 "${DC[@]}" --profile remote-scanner config --format json)
expect "remote-scanner profile: double lock and isolation" python3 -c '
import json,sys
s=json.loads(sys.argv[1])["services"]
w,p,n=s["scanner"],s["probe"],s["probe-net"]
ok = (w["environment"]["QA_ACTIVE_SCANNER"] == "0" and set(w["networks"]) == {"backend"} and w["user"] == "65531:65534"
      and w.get("group_add") == ["65532"] and any(v["target"] == "/run/qa-probe" and v.get("read_only") for v in w["volumes"])
      and p["network_mode"] == "service:probe-net" and p["cap_drop"] == ["ALL"] and not p.get("cap_add") and p["user"] == "65533:65532"
      and p.get("read_only") and n["cap_add"] == ["NET_ADMIN"] and n["cap_drop"] == ["ALL"] and n.get("read_only")
      and list(n["networks"]) == ["scan"])
sys.exit(0 if ok else 1)' "$PROFILED"
expect "egress trust boundary (approvals, helper state, docker socket, caps)" bash -c "echo \"\$0\" | python3 '$HERE/tools/check_egress_trust_boundary.py'" "$PROFILED"
TAMPERED=$(python3 -c 'import json,sys; c=json.loads(sys.argv[1]); c["services"]["scanner"]["volumes"].append({"type":"bind","source":"/etc/quantumagility","target":"/x"}); print(json.dumps(c))' "$PROFILED")
expect "negative control: worker mounting /etc/quantumagility is flagged" bash -c "! echo \"\$0\" | python3 '$HERE/tools/check_egress_trust_boundary.py' >/dev/null" "$TAMPERED"
NODNS=$(python3 -c 'import json,sys; c=json.loads(sys.argv[1]); c["services"]["probe-net"].pop("dns",None); print(json.dumps(c))' "$PROFILED")
expect "negative control: probe-net without a TEST-NET-1 dns upstream is flagged" bash -c "! echo \"\$0\" | python3 '$HERE/tools/check_egress_trust_boundary.py' >/dev/null" "$NODNS"
expect "pinned networks: bridge names and subnets" python3 -c '
import json,sys
n=json.loads(sys.argv[1])["networks"]
want={"backend":("qa-backend0","10.250.10.0/24",True),"frontend":("qa-front0","10.250.11.0/24",False),"scan":("qa-scan0","10.250.12.0/28",False)}
ok=all(n[k]["driver_opts"]["com.docker.network.bridge.name"]==b and n[k]["ipam"]["config"][0]["subnet"]==s and bool(n[k].get("internal"))==i for k,(b,s,i) in want.items())
sys.exit(0 if ok else 1)' "$PROFILED"

echo "== probe log contains only fixed outcome codes"
expect "probe log lines are fixed codes" bash -c "! docker logs '$N-probe' 2>&1 | grep -v -E '^(probe ready|probe request outcome=[a-z_]+|probe startup refused: [A-Za-z]+)$' | grep -q ."

echo "== result: $passes passed, $fails failed"
exit $fails
