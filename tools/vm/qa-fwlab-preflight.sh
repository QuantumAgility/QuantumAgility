#!/usr/bin/env bash
# qa-fwlab-01 İÇİNDE çalışır (labadmin, VM içi sudo): cloud-init sonrası ortamı gerçekten ölçer.
# Kernel testleri ancak bütün kontroller geçerse başlar. Çıktı: satır başına PASS/FAIL + JSON özet.
# Kullanım (host'tan): ssh … labadmin@<vm> 'bash -s' < tools/vm/qa-fwlab-preflight.sh            (aktarım öncesi)
#                     ssh … labadmin@<vm> 'bash -s -- <image>' < tools/vm/qa-fwlab-preflight.sh  (aktarım sonrası)
set -uo pipefail
fails=0; declare -A facts
pass() { echo "PASS $*"; }; fail() { echo "FAIL $*"; fails=$((fails+1)); }
want() { local name=$1 got=$2 exp=$3; facts[$name]=$got; if [ "$got" = "$exp" ]; then pass "$name = $got"; else fail "$name = '$got' (expected '$exp')"; fi; }

timeout 900 cloud-init status --wait >/dev/null 2>&1
want cloud_init "$(cloud-init status 2>/dev/null | awk '/^status:/{print $2}')" done
want provisioned "$(test -f /var/lib/qa-fwlab-provisioned && echo yes || echo no)" yes
want os "$(. /etc/os-release; echo "$ID $VERSION_ID")" "ubuntu 24.04"
facts[kernel]=$(uname -r); pass "kernel = ${facts[kernel]}"
want docker_server "$(sudo docker version --format '{{.Server.Version}}' 2>/dev/null)" 29.1.3
want docker_held "$(apt-mark showhold | grep -cx -E 'docker-ce|docker-ce-cli')" 2
want docker_storage_driver "$(sudo docker info --format '{{.Driver}}' 2>/dev/null)" overlay2
want docker_firewall_backend "$(sudo docker info 2>/dev/null | awk -F': ' '/Firewall Backend/{print $2; exit}')" iptables
want docker_ipv6 "$(sudo python3 -c 'import json;print(json.load(open("/etc/docker/daemon.json")).get("ipv6"))')" False
want iptables_backend "$(sudo iptables --version | grep -o '(legacy)')" "(legacy)"
want iptables_alternative "$(update-alternatives --query iptables | awk '/^Value:/{print $2}')" /usr/sbin/iptables-legacy
want ufw "$(sudo ufw status | awk 'NR==1{print $2}')" active
want nftables_service "$(systemctl is-active nftables)" active
facts[nft_version]=$(sudo nft --version | awk '{print $2}'); pass "nft version = ${facts[nft_version]}"
facts[conntrack]=$(sudo conntrack --version 2>&1 | awk '{print $2; exit}'); [ -n "${facts[conntrack]}" ] && pass "conntrack = ${facts[conntrack]}" || fail "conntrack missing"
want br_netfilter "$(grep -c '^br_netfilter ' /proc/modules)" 0
want docker_key_fpr "$(gpg --batch --quiet --with-colons --show-keys /etc/apt/keyrings/docker.asc | awk -F: '$1=="pub"{p=1;next} p&&$1=="fpr"{print $10;p=0}')" 9DC858229FC7DD38854AE2D88D81803C0EBFCD88
want lab_guard_table "$(sudo nft list table inet qa_lab_guard >/dev/null 2>&1 && echo present || echo missing)" present
want lab_guard_in_config "$(sudo grep -c 'table inet qa_lab_guard' /etc/nftables.conf)" 1
# Lab guard'ın gerçekten çalıştığı: her negatif test, ilgili adlı drop kuralının sayacını test
# öncesi ve sonrası okur; bağlantı başarısız olmalı VE sayaç en az 1 artmalıdır (yalnızca mutlak
# değer yeterli değildir: başka bir nedenle başarısız olan bağlantı kuralı kanıtlamaz).
counter() {   # counter <chain> <comment>
  sudo nft -j list chain inet qa_lab_guard "$1" | python3 -c '
import json, sys
want = sys.argv[1]
for item in json.load(sys.stdin)["nftables"]:
    rule = item.get("rule")
    if rule and rule.get("comment") == want:
        print(sum(e["counter"]["packets"] for e in rule["expr"] if "counter" in e)); break
else:
    print(-1)' "$2"
}
negative() {  # negative <name> <chain> <comment> <command...>
  local name=$1 chain=$2 comment=$3; shift 3
  local before after result
  before=$(counter "$chain" "$comment")
  if "$@" >/dev/null 2>&1; then result=open; else result=blocked; fi
  after=$(counter "$chain" "$comment")
  facts[$name]="$result delta=$((after - before))"
  if [ "$before" -ge 0 ] && [ "$result" = blocked ] && [ $((after - before)) -ge 1 ]; then
    pass "$name: blocked, $comment +$((after - before))"
  else
    fail "$name: result=$result $comment before=$before after=$after"
  fi
}
gw=$(ip -j route show default | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["gateway"])')
tcp() { timeout 4 bash -c "exec 3<>/dev/tcp/$1/$2"; }
negative guard_internet_tcp443 output qa-guard-out-drop tcp 1.1.1.1 443
negative guard_host_gateway_ssh output qa-guard-out-drop tcp "$gw" 22
negative guard_dns_gateway output qa-guard-out-drop timeout 4 dig +time=2 +tries=1 @"$gw" example.com
# Yapısal kontrol: genel established/related kabulü olmamalı (kurulum bağlantıları yaşamaz)
want guard_no_generic_established "$(sudo nft list table inet qa_lab_guard | grep -c -E 'ct state (established,related|related)')" 0
want guard_output_accepts "$(sudo nft list chain inet qa_lab_guard output | grep -c ' accept ')" 2
# Aktarımdan sonra: container trafiği de forward chain'de düşmeli (argüman: yüklenmiş bir image)
if [ -n "${1:-}" ]; then
  negative guard_container_egress forward qa-guard-fwd-out-drop \
    sudo docker run --rm --network bridge --entrypoint python3 "$1" -c 'import socket; socket.create_connection(("1.1.1.1", 443), timeout=3)'
else
  echo "SKIP guard_container_egress (run again with an image argument after the offline transfer)"
fi
python3 - "$fails" <<EOF
import json, sys
facts = {$(for k in "${!facts[@]}"; do printf '"%s": "%s", ' "$k" "${facts[$k]//\"/}"; done)}
print(json.dumps({"preflight_failures": int(sys.argv[1]), "facts": facts}, sort_keys=True))
EOF
echo "== preflight: $fails failure(s)"
exit "$fails"
