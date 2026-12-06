#!/bin/sh
# Root ile, onaylı bir değişiklik penceresinde çalıştırılır. Bu script yalnızca dosya ve dizinleri
# kurar; hiçbir birimi etkinleştirmez veya başlatmaz ve firewall'a dokunmaz.
# Kullanım: sudo deploy/egress/install.sh <repo-checkout>
set -eu
SRC=${1:?checkout path}
test "$(id -u)" = 0
LIB=/usr/local/lib/quantumagility-egress
install -d -o root -g root -m 0755 "$LIB" /etc/quantumagility /var/lib/quantumagility \
    /var/lib/quantumagility/egress /var/lib/quantumagility/egress-status
install -d -o 65531 -g 65531 -m 0700 /var/lib/quantumagility/egress/requests
install -d -o root -g root -m 0755 /var/lib/quantumagility/egress/acks
install -d -o root -g root -m 0700 /var/lib/qa-egress
# Helper kodu root'a ait konuma kopyalanır; root, kullanıcının yazabildiği checkout'tan kod çalıştırmaz
install -o root -g root -m 0644 "$SRC/tools/qa_egress_helper.py" "$SRC/egress_policy.py" "$SRC/strict_json.py" "$LIB/"
for unit in qa-firewall.service qa-egress-helper.service qa-egress-helper.timer qa-egress-helper.path; do
  install -o root -g root -m 0644 "$SRC/deploy/systemd/$unit" "/etc/systemd/system/$unit"
done
if [ ! -e /etc/quantumagility/egress-policy.json ]; then
  echo "create /etc/quantumagility/egress-policy.json (root:root 0644) from deploy/egress-policy.example.json" >&2
fi
systemctl daemon-reload
echo "installed; nothing enabled or started"
