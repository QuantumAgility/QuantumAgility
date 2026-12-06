#!/usr/bin/env bash
# QuantumAgility firewall laboratuvar VM'i (qa-fwlab-01, atılabilir). ONAY OLMADAN ÇALIŞTIRILMAZ.
#
# Kullanım (root'a ait bir kopyadan):
#   sudo /usr/local/sbin/qa-fwlab-create /path/to/qa-fwlab.pub
#
# Yapılanlar:
# - Ön kontroller: root, gerekli binary'ler, KVM, libvirt "default" NAT ağının aktif olması, yeterli
#   bellek ve disk, aynı adlı domain veya disk dosyalarının bulunmaması.
# - Public key sıkı doğrulanır (tek satır ssh-ed25519, 32 baytlık anahtar); yorum atılır.
# - Ubuntu 24.04 cloud image'ı imzalı SHA256SUMS (gpgv + ubuntu-cloudimage-keyring) ile doğrulanır.
# - Docker apt anahtarı host'ta indirilir ve parmak izi (9DC8 5822 9FC7 DD38 854A E2D8 8D81 803C 0EBF CD88)
#   doğrulanmadan VM'e verilmez; VM ağdan anahtar indirmez.
# - cloud-init içeriği Python ile JSON olarak üretilir (JSON geçerli YAML'dır); kullanıcı girdisi
#   YAML'a metin olarak eklenmez (injection yok).
# - VM içinde qa_lab_guard: kurulum bittikten sonra VM uplink'ten hiçbir yeni bağlantı başlatamaz
#   (host, LAN, VPN, diğer VM'ler, internet); içeri yalnızca libvirt gateway'den SSH. Production host
#   firewall'u ve libvirt ağları DEĞİŞTİRİLMEZ (yeni libvirt ağı yok).
# - Hata olursa yalnızca bu çalıştırmada oluşturulan kaynaklar geri alınır (rollback).
set -euo pipefail
umask 022
PUBKEY=${1:?usage: qa-fwlab-create <ed25519 public key file>}
NAME=qa-fwlab-01
TITLE="QuantumAgility firewall lab qa-fwlab-01"
DIR=/var/lib/libvirt/images/qa-fwlab
URL=https://cloud-images.ubuntu.com/releases/24.04/release
IMG=ubuntu-24.04-server-cloudimg-amd64.img
DOCKER_FPR=9DC858229FC7DD38854AE2D88D81803C0EBFCD88
DOCKER_VERSION=5:29.1.3-1~ubuntu.24.04~noble
VCPUS=4; RAM_MB=8192; DISK_GB=40; FREE_DISK_GB=55
CONNECT=qemu:///system

die() { echo "qa-fwlab-create: $*" >&2; exit 3; }

# ---- rollback: yalnızca bu çalıştırmada oluşturulanlar --------------------------------------
CREATED_FILES=(); CREATED_DIR=""; DEFINED_DOMAIN=""; WORK=""; OK=0
rollback() {
  [ "$OK" = 1 ] && { [ -n "$WORK" ] && rm -rf -- "$WORK"; return; }
  echo "qa-fwlab-create: failed; rolling back resources created by this run" >&2
  if [ -n "$DEFINED_DOMAIN" ]; then
    virsh -c "$CONNECT" destroy "$DEFINED_DOMAIN" >/dev/null 2>&1 || true
    virsh -c "$CONNECT" undefine "$DEFINED_DOMAIN" --nvram >/dev/null 2>&1 || virsh -c "$CONNECT" undefine "$DEFINED_DOMAIN" >/dev/null 2>&1 || true
  fi
  for ((i=${#CREATED_FILES[@]}-1; i>=0; i--)); do rm -f -- "${CREATED_FILES[$i]}"; done
  [ -n "$CREATED_DIR" ] && rmdir -- "$CREATED_DIR" 2>/dev/null || true
  [ -n "$WORK" ] && rm -rf -- "$WORK"
}
trap rollback EXIT
trap 'exit 130' INT TERM

# ---- ön kontroller --------------------------------------------------------------------------
[ "$(id -u)" = 0 ] || die "run with sudo"
for bin in virsh virt-install qemu-img cloud-localds curl gpgv gpg sha256sum python3 awk df stat mktemp; do
  command -v "$bin" >/dev/null || die "missing binary: $bin"
done
[ -r /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg ] || die "missing ubuntu-cloudimage-keyring"
[ -c /dev/kvm ] || die "/dev/kvm not available"
grep -qE '(vmx|svm)' /proc/cpuinfo || die "CPU virtualization extensions not present"
grep -qE '^kvm_(intel|amd) ' /proc/modules || die "kvm module not loaded"
virsh -c "$CONNECT" dominfo "$NAME" >/dev/null 2>&1 && die "domain $NAME already exists"
net_xml=$(virsh -c "$CONNECT" net-dumpxml default) || die "libvirt network 'default' not found"
[ "$(virsh -c "$CONNECT" net-info default | awk '/^Active:/{print $2}')" = yes ] || die "network 'default' not active (would need a host firewall change)"
grep -q "<forward mode='nat'" <<<"$net_xml" || die "network 'default' is not a NAT network"
for f in "$DIR/$NAME.qcow2" "$DIR/$NAME-seed.iso" "$DIR/.qa-fwlab-id"; do
  [ ! -e "$f" ] || die "refusing to overwrite existing $f"
done
avail_mb=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)
[ "$avail_mb" -gt $((RAM_MB + 16384)) ] || die "not enough available memory (${avail_mb} MB)"
probe_dir=/var/lib/libvirt/images; [ -d "$DIR" ] && probe_dir=$DIR
free_gb=$(df -P -BG "$probe_dir" | awk 'NR==2{gsub("G","",$4); print $4}')
[ "$free_gb" -ge "$FREE_DISK_GB" ] || die "not enough free disk on $(df -P "$probe_dir" | awk 'NR==2{print $6}') (${free_gb} GB < ${FREE_DISK_GB} GB)"

# ---- public key: sıkı doğrulama (yorum atılır, tek kanonik satır) -----------------------------
KEY=$(python3 -I - "$PUBKEY" <<'PY'
import base64, re, struct, sys
data = open(sys.argv[1], "rb").read(1025)
if len(data) > 1024 or data.count(b"\n") > 1 or (b"\n" in data and not data.endswith(b"\n")):
    sys.exit("public key file must contain exactly one line")
line = data.decode("ascii").rstrip("\n")
m = re.fullmatch(r"ssh-ed25519 ([A-Za-z0-9+/]{68})(?: [A-Za-z0-9@._-]{1,64})?", line)
if not m:
    sys.exit("not a single ssh-ed25519 public key")
blob = base64.b64decode(m.group(1), validate=True)
n = struct.unpack(">I", blob[:4])[0]
if blob[4:4 + n] != b"ssh-ed25519" or struct.unpack(">I", blob[4 + n:8 + n])[0] != 32 or len(blob) != 8 + n + 32:
    sys.exit("malformed ssh-ed25519 key blob")
print("ssh-ed25519 " + m.group(1))
PY
) || die "public key rejected"

WORK=$(mktemp -d -t qa-fwlab-XXXXXX)

# ---- Docker apt anahtarı: host'ta indir, parmak izini doğrula ---------------------------------
curl -fsSL --proto '=https' --tlsv1.2 -o "$WORK/docker.asc" https://download.docker.com/linux/ubuntu/gpg
fprs=$(gpg --batch --quiet --with-colons --show-keys "$WORK/docker.asc" | awk -F: '$1=="pub"{p=1;next} p&&$1=="fpr"{print $10;p=0}')
[ "$fprs" = "$DOCKER_FPR" ] || die "Docker repository key fingerprint mismatch: got '${fprs//$'\n'/,}'"

# ---- base image: imzalı checksum -------------------------------------------------------------
if [ ! -d "$DIR" ]; then install -d -o root -g root -m 0711 "$DIR"; CREATED_DIR=$DIR; fi
curl -fsSL --proto '=https' --tlsv1.2 -o "$WORK/SHA256SUMS" "$URL/SHA256SUMS"
curl -fsSL --proto '=https' --tlsv1.2 -o "$WORK/SHA256SUMS.gpg" "$URL/SHA256SUMS.gpg"
gpgv --keyring /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg "$WORK/SHA256SUMS.gpg" "$WORK/SHA256SUMS" 2>/dev/null \
  || die "SHA256SUMS signature invalid"
expected=$(awk -v f="$IMG" '$2==f || $2=="*"f {print $1}' "$WORK/SHA256SUMS")
[ "${#expected}" = 64 ] || die "no checksum for $IMG"
if [ ! -e "$DIR/$IMG" ]; then
  curl -fsSL --proto '=https' --tlsv1.2 -o "$WORK/$IMG" "$URL/$IMG"
  [ "$(sha256sum "$WORK/$IMG" | awk '{print $1}')" = "$expected" ] || die "image checksum mismatch"
  install -o root -g root -m 0644 "$WORK/$IMG" "$DIR/$IMG"; CREATED_FILES+=("$DIR/$IMG")
else
  [ "$(sha256sum "$DIR/$IMG" | awk '{print $1}')" = "$expected" ] || die "existing $DIR/$IMG does not match the signed checksum"
fi

# ---- cloud-init: Python ile JSON (YAML'ın alt kümesi) olarak üretilir ---------------------------
LABID=$(python3 -I -c 'import secrets; print(secrets.token_hex(16))')
python3 -I - "$WORK" "$NAME" "$KEY" "$DOCKER_VERSION" <<'PY'
import json, sys, os
work, name, key, docker_version = sys.argv[1:5]
docker_key = open(os.path.join(work, "docker.asc")).read()
guard_install = r'''#!/bin/sh
# VM uplink'i varsayılan route'tan bulunur; guard /etc/nftables.conf içine yazılır ve yüklenir.
set -eu
IF=$(ip -j route show default | python3 -c 'import json,sys; r=json.load(sys.stdin); print(r[0]["dev"])')
GW=$(ip -j route show default | python3 -c 'import json,sys; r=json.load(sys.stdin); print(r[0]["gateway"])')
echo "$IF" | grep -Eq '^[A-Za-z0-9._-]{1,15}$'
echo "$GW" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
cat > /etc/nftables.conf <<EOF
#!/usr/sbin/nft -f
flush ruleset
# qa_lab_guard: lab VM uplink'ten yeni bağlantı başlatamaz; içeri yalnızca gateway'den SSH.
table inet qa_lab_guard {
  chain input {
    type filter hook input priority filter - 20; policy accept;
    iifname "$IF" ct state established,related accept
    iifname "$IF" ip saddr $GW tcp dport 22 accept
    iifname "$IF" udp sport 67 udp dport 68 accept
    iifname "$IF" counter drop
  }
  chain output {
    type filter hook output priority filter - 20; policy accept;
    oifname "$IF" ct state established,related accept
    oifname "$IF" udp sport 68 udp dport 67 accept comment "DHCP lease renewal only"
    oifname "$IF" counter drop
  }
  chain forward {
    type filter hook forward priority filter - 20; policy accept;
    oifname "$IF" ct state established,related accept
    oifname "$IF" counter drop
    iifname "$IF" counter drop
  }
}
EOF
nft -c -f /etc/nftables.conf
systemctl enable nftables
systemctl restart nftables
nft list table inet qa_lab_guard >/dev/null
'''
doc = {
    "hostname": name, "disable_root": True, "ssh_pwauth": False, "package_update": True,
    "users": [{"name": "labadmin", "groups": ["adm", "sudo"], "sudo": ["ALL=(ALL) NOPASSWD:ALL"],
               "shell": "/bin/bash", "lock_passwd": True, "ssh_authorized_keys": [key]}],
    "packages": ["qemu-guest-agent", "ca-certificates", "curl", "nftables", "ufw", "conntrack", "iproute2",
                 "python3", "jq", "socat", "tcpdump", "dnsutils", "netcat-openbsd"],
    "write_files": [
        {"path": "/etc/apt/keyrings/docker.asc", "permissions": "0644", "content": docker_key},
        {"path": "/etc/apt/sources.list.d/docker.list", "permissions": "0644",
         "content": "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu noble stable\n"},
        {"path": "/etc/docker/daemon.json", "permissions": "0644", "content": json.dumps({"firewall-backend": "iptables", "ipv6": False}) + "\n"},
        {"path": "/usr/local/sbin/qa-lab-guard-install", "permissions": "0755", "content": guard_install},
    ],
    "runcmd": [
        ["systemctl", "enable", "--now", "qemu-guest-agent"],
        ["update-alternatives", "--set", "iptables", "/usr/sbin/iptables-legacy"],
        ["update-alternatives", "--set", "ip6tables", "/usr/sbin/ip6tables-legacy"],
        ["apt-get", "update"],
        ["apt-get", "install", "-y", f"docker-ce={docker_version}", f"docker-ce-cli={docker_version}",
         "containerd.io", "docker-compose-plugin"],
        ["apt-mark", "hold", "docker-ce", "docker-ce-cli"],
        ["usermod", "-aG", "docker", "labadmin"],
        ["systemctl", "restart", "docker"],
        ["ufw", "allow", "22/tcp"],
        ["ufw", "--force", "enable"],
        ["/usr/local/sbin/qa-lab-guard-install"],
        ["touch", "/var/lib/qa-fwlab-provisioned"],
    ],
}
with open(os.path.join(work, "user-data"), "w") as f:
    f.write("#cloud-config\n" + json.dumps(doc, indent=1) + "\n")
with open(os.path.join(work, "meta-data"), "w") as f:
    f.write(json.dumps({"instance-id": name, "local-hostname": name}) + "\n")
PY

# ---- disk, seed, domain ----------------------------------------------------------------------
qemu-img create -q -f qcow2 -F qcow2 -b "$DIR/$IMG" "$DIR/$NAME.qcow2" "${DISK_GB}G"; CREATED_FILES+=("$DIR/$NAME.qcow2")
cloud-localds "$DIR/$NAME-seed.iso" "$WORK/user-data" "$WORK/meta-data"; CREATED_FILES+=("$DIR/$NAME-seed.iso")
install -o root -g root -m 0600 /dev/null "$DIR/.qa-fwlab-id"; CREATED_FILES+=("$DIR/.qa-fwlab-id")
printf '%s\n' "$LABID" > "$DIR/.qa-fwlab-id"
virt-install --connect "$CONNECT" --name "$NAME" --memory "$RAM_MB" --vcpus "$VCPUS" \
  --metadata "title=$TITLE,description=qa-fwlab:$LABID" \
  --disk "path=$DIR/$NAME.qcow2,format=qcow2,bus=virtio" --disk "path=$DIR/$NAME-seed.iso,device=cdrom" \
  --osinfo ubuntu24.04 --network network=default,model=virtio --graphics none --console pty,target_type=serial \
  --import --noautoconsole
DEFINED_DOMAIN=$NAME
virsh -c "$CONNECT" autostart --disable "$NAME" >/dev/null
[ "$(virsh -c "$CONNECT" domstate "$NAME")" = running ] || virsh -c "$CONNECT" start "$NAME" >/dev/null
OK=1
echo "created $NAME: ${VCPUS} vCPU, ${RAM_MB} MB, ${DISK_GB} GB, no GPU, autostart off, network 'default'"
echo "lab id stored in $DIR/.qa-fwlab-id; provisioning takes several minutes (cloud-init)"
