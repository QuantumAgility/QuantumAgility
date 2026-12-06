#!/usr/bin/env bash
# QuantumAgility firewall laboratuvar VM'i (atılabilir). ONAY OLMADAN ÇALIŞTIRILMAZ.
#
# Kullanım:  sudo tools/vm/qa-fwlab-create.sh /path/to/qa-fwlab.pub
#   Önce (sudo'suz): ssh-keygen -t ed25519 -N "" -C qa-fwlab -f ~/.ssh/qa-fwlab
#
# Yapılanlar: Ubuntu 24.04 cloud image'ını indirir ve imzalı SHA256SUMS ile doğrular; 40 GB overlay
# disk ve cloud-init seed oluşturur; 4 vCPU / 8 GB RAM, GPU yok, otomatik başlatma yok olarak tanımlar.
# Ağ: mevcut ve zaten aktif libvirt "default" NAT ağı. Yeni libvirt ağı OLUŞTURULMAZ (yeni host
# firewall kuralı eklenmez). CI ağına (mcptoai-ci-net) ve diğer VM'lere dokunulmaz.
# VM içinde: Docker 29.1.3 (iptables-legacy backend), ufw, nftables, conntrack — production ile aynı.
set -euo pipefail
PUBKEY=${1:?ssh public key path}
NAME=qa-fwlab-01
DIR=/var/lib/libvirt/images/qa-fwlab
URL=https://cloud-images.ubuntu.com/releases/24.04/release
IMG=ubuntu-24.04-server-cloudimg-amd64.img
VCPUS=4; RAM_MB=8192; DISK_GB=40
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 2; }
[ -r "$PUBKEY" ] && grep -q '^ssh-ed25519 ' "$PUBKEY" || { echo "need an ed25519 public key file" >&2; exit 2; }
virsh -c qemu:///system dominfo "$NAME" >/dev/null 2>&1 && { echo "$NAME already exists; refusing" >&2; exit 3; }
[ "$(virsh -c qemu:///system net-info default | awk '/^Active:/{print $2}')" = yes ] || { echo "libvirt default network not active; refusing (would need a host firewall change)" >&2; exit 3; }
avail_mb=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)
[ "$avail_mb" -gt $((RAM_MB + 16384)) ] || { echo "not enough free memory (${avail_mb} MB)" >&2; exit 3; }
install -d -m 0711 "$DIR"
cd "$DIR"
curl -fsSL -o SHA256SUMS "$URL/SHA256SUMS"
curl -fsSL -o SHA256SUMS.gpg "$URL/SHA256SUMS.gpg"
gpgv --keyring /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg SHA256SUMS.gpg SHA256SUMS
[ -f "$IMG" ] || curl -fsSL -o "$IMG" "$URL/$IMG"
grep " \*\?$IMG\$" SHA256SUMS | sed 's/ \*/  /' | sha256sum -c -
qemu-img create -f qcow2 -F qcow2 -b "$DIR/$IMG" "$DIR/$NAME.qcow2" "${DISK_GB}G"
KEY=$(cat "$PUBKEY")
cat > user-data <<CLOUD
#cloud-config
hostname: $NAME
disable_root: true
ssh_pwauth: false
users:
  - name: labadmin
    groups: [adm, sudo]
    sudo: ['ALL=(ALL) NOPASSWD:ALL']
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys: ["$KEY"]
package_update: true
packages: [qemu-guest-agent, ca-certificates, curl, gnupg, nftables, ufw, conntrack, iproute2, python3, jq, git]
write_files:
  - path: /etc/docker/daemon.json
    content: '{"firewall-backend": "iptables", "ipv6": false}'
runcmd:
  - [systemctl, enable, --now, qemu-guest-agent]
  - install -m 0755 -d /etc/apt/keyrings
  - curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  - sh -c 'echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu noble stable" > /etc/apt/sources.list.d/docker.list'
  - apt-get update
  - apt-get install -y docker-ce=5:29.1.3-1~ubuntu.24.04~noble docker-ce-cli=5:29.1.3-1~ubuntu.24.04~noble containerd.io docker-compose-plugin
  - update-alternatives --set iptables /usr/sbin/iptables-legacy
  - systemctl restart docker
  - ufw allow 22/tcp
  - ufw --force enable
  - systemctl enable --now nftables
  - usermod -aG docker labadmin
CLOUD
printf 'instance-id: %s\nlocal-hostname: %s\n' "$NAME" "$NAME" > meta-data
cloud-localds "$DIR/$NAME-seed.iso" user-data meta-data
virt-install --connect qemu:///system --name "$NAME" --memory "$RAM_MB" --vcpus "$VCPUS" \
  --disk "path=$DIR/$NAME.qcow2,format=qcow2,bus=virtio" --disk "path=$DIR/$NAME-seed.iso,device=cdrom" \
  --osinfo ubuntu24.04 --network network=default,model=virtio --graphics none --console pty,target_type=serial \
  --import --noautoconsole --noreboot
virsh -c qemu:///system autostart --disable "$NAME" >/dev/null
virsh -c qemu:///system start "$NAME"
echo "created $NAME (4 vCPU, 8 GB, 40 GB, no GPU, no autostart) on libvirt network 'default'"
echo "address: virsh -c qemu:///system domifaddr $NAME   then: ssh -i ~/.ssh/qa-fwlab labadmin@<address>"
