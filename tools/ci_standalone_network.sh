#!/bin/bash
set -eu
image=$1
sshimage=$2
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
n=qa-standalone-$$
trap 'docker rm -f -v "$n-tls" "$n-ssh" >/dev/null 2>&1 || true; docker network rm "$n" >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT
chmod 755 "$tmp"
python3 -m venv "$tmp/build-venv"
"$tmp/build-venv/bin/python" -m pip wheel --no-deps --wheel-dir "$tmp" .
docker network create --internal "$n" >/dev/null
docker run -d --name "$n-tls" --network "$n" --entrypoint sh "$image" -c 'openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=fixture.test -keyout /tmp/key -out /tmp/cert -days 1 >/dev/null 2>&1 && exec openssl s_server -accept 8443 -cert /tmp/cert -key /tmp/key -tls1_3 -groups X25519MLKEM768:X25519 -quiet -www' >/dev/null
docker run -d --name "$n-ssh" --network "$n" --entrypoint sh "$sshimage" -c 'ssh-keygen -q -t ed25519 -N "" -f /tmp/host; ssh-keygen -q -t ed25519 -N "" -f /tmp/other; printf "%s\n" "Port 2222" "ListenAddress 0.0.0.0" "HostKey /tmp/host" "PidFile /tmp/sshd.pid" "StrictModes no" "UsePAM no" "PasswordAuthentication no" "KbdInteractiveAuthentication no" "PubkeyAuthentication no" "HostbasedAuthentication no" "PermitRootLogin no" > /tmp/sshd_config; exec /usr/sbin/sshd -D -e -f /tmp/sshd_config' >/dev/null
tls=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$n-tls")
ssh=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$n-ssh")
subnet=$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$n")
printf '{"schema":"qa-network-policy-1","protected_networks":[{"network":"10.250.10.0/24","label":"management"}],"private_networks":["%s"]}\n' "$subnet" > "$tmp/policy.json"
for i in $(seq 1 30); do
 if docker exec "$n-ssh" cat /tmp/host.pub > "$tmp/host.pub" && docker exec "$n-ssh" cat /tmp/other.pub > "$tmp/other.pub"; then break; fi
 sleep 1
done
docker run --rm --network "$n" --entrypoint sh -v "$tmp:/wheel:ro" -e TLS_IP="$tls" -e SSH_IP="$ssh" "$image" -c '
set -eu
python -m pip install --no-cache-dir --no-index --no-deps --target /tmp/pkg /wheel/*.whl
cd /tmp
export PYTHONPATH=/tmp/pkg
python -c "import socket,time,os
for host,port in [(os.environ[\"TLS_IP\"],8443),(os.environ[\"SSH_IP\"],2222)]:
 for i in range(50):
  try:
   socket.create_connection((host,port),.5).close(); break
  except OSError: time.sleep(.2)
 else: raise RuntimeError(\"fixture unavailable\")"
python -m quantumagility scan tls --target "$TLS_IP" --port 8443 --network-policy /wheel/policy.json --authorized --allow-private --server-name fixture.test > tls.json
python -m quantumagility scan ssh --target "$SSH_IP" --port 2222 --network-policy /wheel/policy.json --authorized --allow-private --ssh-host-key "$(cat /wheel/host.pub)" > good.json
python -m quantumagility scan ssh --target "$SSH_IP" --port 2222 --network-policy /wheel/policy.json --authorized --allow-private --ssh-host-key "$(cat /wheel/other.pub)" > bad.json
python -m quantumagility scan ssh --target "$SSH_IP" --port 2222 --network-policy /wheel/policy.json --authorized --allow-private > unknown.json
python -c "import json
t=json.load(open(\"tls.json\")); assert t[\"result\"][\"baseline\"][\"established\"]; assert \"X25519MLKEM768\" in t[\"result\"][\"verified_hybrid_groups\"]; assert t[\"network_policy\"][\"kernel_enforcement\"]==\"not_verified\"
g,b,u=[json.load(open(x))[\"result\"] for x in (\"good.json\",\"bad.json\",\"unknown.json\")]
assert g[\"host_key_verified\"] and g[\"status\"]==\"hybrid_verified\"
assert b[\"host_key_status\"]==\"mismatch\" and not b[\"host_key_verified\"]
assert u[\"host_key_status\"]==\"unknown_host\" and not u[\"host_key_verified\"]
assert not any(x[\"user_authenticated\"] for x in (g,b,u))"
python -m quantumagility assess tls.json >/dev/null
echo STANDALONE_NETWORK_PASS
'
