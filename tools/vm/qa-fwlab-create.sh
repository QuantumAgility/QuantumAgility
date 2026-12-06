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
# Her yol oluşturulmadan ÖNCE sahiplenilir (yolun var olmadığı doğrulanır). Oluşturma yarıda kalsa
# bile (qemu-img, cloud-localds, install) kalan dosya bu çalıştırmaya aittir. Temizlikte silinmeden
# önce: sembolik bağlantı değil, sahibi root, normal dosya/dizin ve (kaydedildiyse) aynı inode.
# Domain yalnızca açıklaması bu çalıştırmanın rastgele lab kimliğini taşıyorsa geri alınır.
OWNER_UID=${QA_FWLAB_OWNER_UID:-0}       # yalnızca script testleri için değiştirilir
CLAIMED=(); declare -A INODE=(); LABID=""; WORK=""; OK=0
claim() {                                # claim <yol>: yok olmalı; sonra oluşturulabilir
  [ ! -e "$1" ] && [ ! -L "$1" ] || die "refusing to use existing $1"
  CLAIMED+=("$1")
}
created() { INODE["$1"]=$(stat -c %d:%i -- "$1"); }   # created <yol>: oluşturma tamamlandı
owned_by_run() {
  local p=$1
  [ -e "$p" ] && [ ! -L "$p" ] || return 1
  [ "$(stat -c %u -- "$p")" = "$OWNER_UID" ] || return 1
  [ -z "${INODE[$p]:-}" ] || [ "$(stat -c %d:%i -- "$p")" = "${INODE[$p]}" ] || return 1
  return 0
}
rollback() {
  [ "$OK" = 1 ] && { [ -n "$WORK" ] && rm -rf -- "$WORK"; return; }
  echo "qa-fwlab-create: failed; rolling back resources created by this run" >&2
  if [ -n "$LABID" ] && [ "$(virsh -c "$CONNECT" desc "$NAME" 2>/dev/null)" = "qa-fwlab:$LABID" ]; then
    virsh -c "$CONNECT" destroy "$NAME" >/dev/null 2>&1 || true
    virsh -c "$CONNECT" undefine "$NAME" --nvram >/dev/null 2>&1 || virsh -c "$CONNECT" undefine "$NAME" >/dev/null 2>&1 || true
  fi
  for ((i=${#CLAIMED[@]}-1; i>=0; i--)); do
    p=${CLAIMED[$i]}
    if owned_by_run "$p"; then
      if [ -d "$p" ]; then rmdir -- "$p" 2>/dev/null || echo "kept non-empty $p" >&2; else rm -f -- "$p"; fi
    elif [ -e "$p" ] || [ -L "$p" ]; then
      echo "not removing $p: ownership or identity changed" >&2
    fi
  done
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
safe_dir() {                             # root'a ait, sembolik bağlantı değil, grup/diğerleri yazamaz
  [ -d "$1" ] && [ ! -L "$1" ] || die "$1 is not a real directory"
  [ "$(stat -c %u:%g -- "$1")" = "$OWNER_UID:$OWNER_UID" ] || die "$1 not owned by root:root"
  [ $(( 0$(stat -c %a -- "$1") & 022 )) = 0 ] || die "$1 is group/world-writable"
}
safe_dir "$(dirname "$DIR")"
[ ! -e "$DIR" ] && [ ! -L "$DIR" ] || safe_dir "$DIR"
for f in "$DIR/$NAME.qcow2" "$DIR/$NAME-seed.iso" "$DIR/.qa-fwlab-id"; do
  [ ! -e "$f" ] && [ ! -L "$f" ] || die "refusing to overwrite existing $f"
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
if [ ! -e "$DIR" ] && [ ! -L "$DIR" ]; then claim "$DIR"; install -d -o root -g root -m 0711 "$DIR"; created "$DIR"; fi
safe_dir "$DIR"
curl -fsSL --proto '=https' --tlsv1.2 -o "$WORK/SHA256SUMS" "$URL/SHA256SUMS"
curl -fsSL --proto '=https' --tlsv1.2 -o "$WORK/SHA256SUMS.gpg" "$URL/SHA256SUMS.gpg"
gpgv --keyring /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg "$WORK/SHA256SUMS.gpg" "$WORK/SHA256SUMS" 2>/dev/null \
  || die "SHA256SUMS signature invalid"
expected=$(awk -v f="$IMG" '$2==f || $2=="*"f {print $1}' "$WORK/SHA256SUMS")
[ "${#expected}" = 64 ] || die "no checksum for $IMG"
if [ ! -e "$DIR/$IMG" ] && [ ! -L "$DIR/$IMG" ]; then
  curl -fsSL --proto '=https' --tlsv1.2 -o "$WORK/$IMG" "$URL/$IMG"
  [ "$(sha256sum "$WORK/$IMG" | awk '{print $1}')" = "$expected" ] || die "image checksum mismatch"
  claim "$DIR/$IMG"; install -o root -g root -m 0644 "$WORK/$IMG" "$DIR/$IMG"; created "$DIR/$IMG"
else
  # Önceden indirilmiş base image: normal dosya, root'a ait, tek bağlantı, yazılamaz, backing file yok
  [ -f "$DIR/$IMG" ] && [ ! -L "$DIR/$IMG" ] || die "$DIR/$IMG is not a regular file"
  [ "$(stat -c %u:%h -- "$DIR/$IMG")" = "$OWNER_UID:1" ] || die "$DIR/$IMG has unexpected owner or link count"
  [ $(( 0$(stat -c %a -- "$DIR/$IMG") & 022 )) = 0 ] || die "$DIR/$IMG is group/world-writable"
  [ "$(sha256sum "$DIR/$IMG" | awk '{print $1}')" = "$expected" ] || die "existing $DIR/$IMG does not match the signed checksum"
fi
qemu-img info --output=json "$DIR/$IMG" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("format")=="qcow2" and "backing-filename" not in d else 1)' \
  || die "base image must be a standalone qcow2"

# ---- cloud-init: Python ile JSON (YAML'ın alt kümesi) olarak üretilir ---------------------------
LABID=$(python3 -I -c 'import secrets; print(secrets.token_hex(16))')   # domain rollback kimliği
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
  # Genel established/related kabulü YOKTUR: kurulum sırasında açılmış dış bağlantılar guard
  # yüklendiği anda iki yönde de düşer. Yalnızca gateway'den gelen SSH ve DHCP.
  chain input {
    type filter hook input priority filter - 20; policy accept;
    iifname "$IF" ip saddr $GW tcp dport 22 accept comment "qa-guard-in-ssh"
    iifname "$IF" udp sport 67 udp dport 68 accept comment "qa-guard-in-dhcp"
    iifname "$IF" counter drop comment "qa-guard-in-drop"
  }
  chain output {
    type filter hook output priority filter - 20; policy accept;
    oifname "$IF" ip daddr $GW tcp sport 22 ct state established accept comment "qa-guard-out-ssh-reply"
    oifname "$IF" udp sport 68 udp dport 67 accept comment "qa-guard-out-dhcp"
    oifname "$IF" counter drop comment "qa-guard-out-drop"
  }
  chain forward {
    type filter hook forward priority filter - 20; policy accept;
    oifname "$IF" counter drop comment "qa-guard-fwd-out-drop"
    iifname "$IF" counter drop comment "qa-guard-fwd-in-drop"
  }
}
EOF
nft -c -f /etc/nftables.conf
systemctl enable nftables
systemctl restart nftables
nft list table inet qa_lab_guard >/dev/null
# Kurulumdan kalan bağlantı izleri de silinir (yalnızca bu VM'de; kurallar zaten durumsuzdur)
conntrack -F >/dev/null 2>&1 || true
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
        {"path": "/etc/docker/daemon.json", "permissions": "0644", "content": json.dumps({"firewall-backend": "iptables", "ipv6": False, "features": {"containerd-snapshotter": False}}) + "\n"},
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
claim "$DIR/$NAME.qcow2"; qemu-img create -q -f qcow2 -F qcow2 -b "$DIR/$IMG" "$DIR/$NAME.qcow2" "${DISK_GB}G"; created "$DIR/$NAME.qcow2"
claim "$DIR/$NAME-seed.iso"; cloud-localds "$DIR/$NAME-seed.iso" "$WORK/user-data" "$WORK/meta-data"; created "$DIR/$NAME-seed.iso"
claim "$DIR/.qa-fwlab-id"; install -o root -g root -m 0600 /dev/null "$DIR/.qa-fwlab-id"; created "$DIR/.qa-fwlab-id"
printf '%s\n' "$LABID" > "$DIR/.qa-fwlab-id"
virt-install --connect "$CONNECT" --name "$NAME" --memory "$RAM_MB" --vcpus "$VCPUS" \
  --metadata "title=$TITLE,description=qa-fwlab:$LABID" \
  --disk "path=$DIR/$NAME.qcow2,format=qcow2,bus=virtio" --disk "path=$DIR/$NAME-seed.iso,device=cdrom" \
  --osinfo ubuntu24.04 --network network=default,model=virtio --graphics none --console pty,target_type=serial \
  --channel unix,target.type=virtio,name=org.qemu.guest_agent.0 \
  --import --noautoconsole
virsh -c "$CONNECT" autostart --disable "$NAME" >/dev/null
[ "$(virsh -c "$CONNECT" domstate "$NAME")" = running ] || virsh -c "$CONNECT" start "$NAME" >/dev/null
OK=1
echo "created $NAME: ${VCPUS} vCPU, ${RAM_MB} MB, ${DISK_GB} GB, no GPU, autostart off, network 'default'"
echo "lab id stored in $DIR/.qa-fwlab-id; provisioning takes several minutes (cloud-init)"
