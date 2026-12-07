#!/usr/bin/env bash
# qa-fwlab-01'e çevrimdışı aktarım (VM uplink guard aktifken; VM dışarıya hiçbir bağlantı açamaz).
# Host'ta, root OLMADAN çalışır (libvirt grubu üyesi kullanıcı). Kullanım:
#   tools/vm/qa-fwlab-transfer.sh <commit>
#
# 1. Domain başlığı lab'a ait olmalı; VM adresi libvirt DHCP kiralamasından okunur.
# 2. VM'in SSH host anahtarı hypervisor'ın qemu-guest-agent kanalından okunur ve ayrı bir
#    known_hosts dosyasına sabitlenir; bütün bağlantılar StrictHostKeyChecking=yes (TOFU yok).
# 3. Commit'in temiz `git archive` çıktısından kaynak arşivi ve test/probe/probe-net/sshd image'ları
#    üretilir; SHA-256 özetleri, image kimliği (katman diff ID'leri + kullanıcı/entrypoint/cmd/env/
#    workdir) ve kaynak ağacı özeti bir manifest'e yazılır.
# 4. Dosyalar SSH (stdin) ile aktarılır; VM'de özetler, image ID'leri ve kaynak özeti doğrulanmadan
#    hiçbir şey yüklenmez.
# VM'deki diğer araçlar (nft, conntrack, socat, tcpdump, dig, nc, jq, python3) cloud-init ile guard'dan
# ÖNCE kurulur; Python bağımlılıkları yalnızca image'ların içindedir. Hiçbir paket ağdan indirilmez.
set -euo pipefail
COMMIT=$(git -C "$(dirname "$0")/../.." rev-parse --verify "${1:?commit}^{commit}")
REPO=$(git -C "$(dirname "$0")/../.." rev-parse --show-toplevel)
NAME=qa-fwlab-01
TITLE="QuantumAgility firewall lab qa-fwlab-01"
CONNECT=qemu:///system
KEY=$HOME/.ssh/qa-fwlab
KNOWN=$HOME/.ssh/qa-fwlab_known_hosts
TAG=${COMMIT:0:12}
die() { echo "qa-fwlab-transfer: $*" >&2; exit 3; }

[ "$(virsh -c "$CONNECT" desc "$NAME" --title 2>/dev/null)" = "$TITLE" ] || die "domain $NAME is not the firewall lab"
[ "$(virsh -c "$CONNECT" domstate "$NAME")" = running ] || die "$NAME not running"
IP=$(virsh -c "$CONNECT" domifaddr "$NAME" --source lease | awk '$3=="ipv4"{split($4,a,"/"); print a[1]; exit}')
python3 -I -c 'import ipaddress,sys; ip=ipaddress.IPv4Address(sys.argv[1]); sys.exit(0 if ip in ipaddress.ip_network("192.168.122.0/24") else 1)' "$IP" \
  || die "unexpected VM address '$IP'"

# --- host anahtarını guest-agent kanalından sabitle -------------------------------------------
agent() { virsh -c "$CONNECT" qemu-agent-command "$NAME" "$1"; }
handle=$(agent '{"execute":"guest-file-open","arguments":{"path":"/etc/ssh/ssh_host_ed25519_key.pub","mode":"r"}}' \
  | python3 -I -c 'import json,sys; print(int(json.load(sys.stdin)["return"]))')
hostkey=$(agent "{\"execute\":\"guest-file-read\",\"arguments\":{\"handle\":$handle,\"count\":4096}}" \
  | python3 -I -c 'import base64,json,re,sys
data = base64.b64decode(json.load(sys.stdin)["return"]["buf-b64"]).decode("ascii").split()
assert data[0] == "ssh-ed25519" and re.fullmatch(r"[A-Za-z0-9+/]{68}", data[1])
print(data[0], data[1])')
agent "{\"execute\":\"guest-file-close\",\"arguments\":{\"handle\":$handle}}" >/dev/null
umask 077
printf '%s %s\n' "$IP" "$hostkey" > "$KNOWN"
SSH=(ssh -i "$KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$KNOWN" "labadmin@$IP")
"${SSH[@]}" true || die "ssh with pinned host key failed"
echo "host key pinned via guest agent: $(ssh-keygen -lf "$KNOWN" | awk '{print $2}')"

# --- artifact'lar: temiz commit'ten ---------------------------------------------------------
OUT=$(mktemp -d -t qa-fwlab-xfer-XXXXXX); trap 'rm -rf "$OUT"' EXIT
CTX=$OUT/ctx; mkdir "$CTX"
git -C "$REPO" archive --format=tar -o "$OUT/source.tar" "$COMMIT"
tar -x -C "$CTX" -f "$OUT/source.tar"
read -r TREE FILES < <(python3 -I "$CTX/tools/source_digest.py" "$CTX")
docker build -q --target test --build-arg SOURCE_COMMIT="$COMMIT" -t "qa-lab/test:$TAG" "$CTX" >/dev/null
docker build -q -f "$CTX/Dockerfile.probe" -t "qa-lab/probe:$TAG" "$CTX" >/dev/null
docker build -q -f "$CTX/Dockerfile.probe-netns" -t "qa-lab/netns:$TAG" "$CTX" >/dev/null
docker build -q -f "$CTX/Dockerfile.sshtest" --build-arg BASE="qa-lab/test:$TAG" -t "qa-lab/ssh:$TAG" "$CTX" >/dev/null
# Entegre uçtan uca tarama (VM) için: production runtime image'ı ve pinlenmiş PostgreSQL/Redis image'ları
docker build -q --target runtime --build-arg SOURCE_COMMIT="$COMMIT" -t "qa-lab/runtime:$TAG" "$CTX" >/dev/null
PG_PIN=postgres:16@sha256:33f923b05f64ca54ac4401c01126a6b92afe839a0aa0a52bc5aeb5cc958e5f20
REDIS_PIN=redis:7-alpine@sha256:efc27681bf81e6ed55cb581718b7818c6c04c39b1f9aa40854edd3ea2241b6ed
docker image inspect "$PG_PIN" >/dev/null && docker image inspect "$REDIS_PIN" >/dev/null || die "pinned postgres/redis images missing on the host"
docker tag "$PG_PIN" "qa-lab/postgres:$TAG"; docker tag "$REDIS_PIN" "qa-lab/redis:$TAG"
IMAGES=("qa-lab/test:$TAG" "qa-lab/probe:$TAG" "qa-lab/netns:$TAG" "qa-lab/ssh:$TAG" "qa-lab/runtime:$TAG" "qa-lab/postgres:$TAG" "qa-lab/redis:$TAG")
docker save -o "$OUT/images.tar" "${IMAGES[@]}"
python3 -I - "$OUT" "$COMMIT" "$TREE" "$FILES" "${IMAGES[@]}" <<'PY'
import hashlib, json, subprocess, sys
out, commit, tree, files, *images = sys.argv[1:]
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
# Image kimliği: içerik (katman diff ID'leri) + güvenlikle ilgili yapılandırma. `.Id` depoya göre
# değişir (overlay2'de config özeti, containerd deposunda manifest özeti); bu yüzden kullanılmaz.
FIELDS = "{{json .RootFS.Layers}}|{{json .Config.User}}|{{json .Config.Entrypoint}}|{{json .Config.Cmd}}|{{json .Config.Env}}|{{json .Config.WorkingDir}}"
ids = {i: subprocess.run(["docker", "image", "inspect", "-f", FIELDS, i], capture_output=True, text=True, check=True).stdout.strip() for i in images}
json.dump({"commit": commit, "source_tree_sha256": tree, "source_files": int(files),
           "files": {"source.tar": sha(f"{out}/source.tar"), "images.tar": sha(f"{out}/images.tar")}, "images": ids},
          open(f"{out}/manifest.json", "w"), indent=1, sort_keys=True)
PY
echo "manifest: $(sha256sum "$OUT/manifest.json" | awk '{print $1}') commit=$COMMIT tree=${TREE:0:12} files=$FILES"

# --- aktarım (SSH stdin) ve VM tarafında doğrulama ---------------------------------------------
DEST=qa-lab/$TAG
"${SSH[@]}" "rm -rf ~/$DEST && mkdir -p ~/$DEST"
for f in manifest.json source.tar images.tar; do
  "${SSH[@]}" "cat > ~/$DEST/$f" < "$OUT/$f"
done
"${SSH[@]}" "cd ~/$DEST && python3 -I - " <<'PY'
import hashlib, json, os, subprocess, sys, tarfile
m = json.load(open("manifest.json"))
for name, digest in m["files"].items():
    if hashlib.sha256(open(name, "rb").read()).hexdigest() != digest:
        sys.exit(f"checksum mismatch: {name}")
os.makedirs("src", exist_ok=True)
with tarfile.open("source.tar") as t:
    t.extractall("src", filter="data")
tree, files = subprocess.run(["python3", "-I", "src/tools/source_digest.py", "src"], capture_output=True, text=True, check=True).stdout.split()
if (tree, int(files)) != (m["source_tree_sha256"], m["source_files"]):
    sys.exit("source tree digest mismatch")
subprocess.run(["docker", "load", "-q", "-i", "images.tar"], check=True, stdout=subprocess.DEVNULL)
FIELDS = "{{json .RootFS.Layers}}|{{json .Config.User}}|{{json .Config.Entrypoint}}|{{json .Config.Cmd}}|{{json .Config.Env}}|{{json .Config.WorkingDir}}"
for image, expected in m["images"].items():
    got = subprocess.run(["docker", "image", "inspect", "-f", FIELDS, image], capture_output=True, text=True, check=True).stdout.strip()
    if got != expected:
        sys.exit(f"image content/config mismatch: {image}")
os.remove("images.tar")
print(f"verified in VM: commit {m['commit'][:12]}, source tree {m['source_tree_sha256'][:12]} ({m['source_files']} files), {len(m['images'])} images")
PY
for i in "${IMAGES[@]}"; do docker image rm "$i" >/dev/null; done
echo "transfer complete: ~/$DEST on $NAME"
