#!/usr/bin/env bash
# qa-fwlab-01'i ve yalnızca ona ait diskleri siler. ONAY OLMADAN ÇALIŞTIRILMAZ.
# Kullanım: sudo /usr/local/sbin/qa-fwlab-destroy [--purge-base-image]
# Silmeden önce doğrulanır: domain başlığı, açıklamadaki lab kimliği (= root'a ait .qa-fwlab-id),
# domain'in bütün diskleri lab dizininde ve beklenen adlarda. Uymayan hiçbir şey silinmez.
set -euo pipefail
NAME=qa-fwlab-01
TITLE="QuantumAgility firewall lab qa-fwlab-01"
DIR=/var/lib/libvirt/images/qa-fwlab
IMG=ubuntu-24.04-server-cloudimg-amd64.img
CONNECT=qemu:///system
die() { echo "qa-fwlab-destroy: $*" >&2; exit 3; }
[ "$(id -u)" = 0 ] || die "run with sudo"
PURGE=0; [ "${1:-}" = "--purge-base-image" ] && PURGE=1
[ -d "$DIR" ] && [ ! -L "$DIR" ] || die "$DIR missing or a symlink"
[ "$(stat -c %u "$DIR")" = 0 ] || die "$DIR not owned by root"
IDFILE=$DIR/.qa-fwlab-id
[ -f "$IDFILE" ] && [ ! -L "$IDFILE" ] && [ "$(stat -c %u:%a "$IDFILE")" = "0:600" ] || die "lab id file missing or unsafe"
LABID=$(cat "$IDFILE")
[[ "$LABID" =~ ^[0-9a-f]{32}$ ]] || die "invalid lab id"
virsh -c "$CONNECT" dominfo "$NAME" >/dev/null 2>&1 || die "domain $NAME not found"
[ "$(virsh -c "$CONNECT" desc "$NAME" --title)" = "$TITLE" ] || die "domain title does not match the lab"
[ "$(virsh -c "$CONNECT" desc "$NAME")" = "qa-fwlab:$LABID" ] || die "domain lab id does not match $IDFILE"
mapfile -t DISKS < <(virsh -c "$CONNECT" domblklist "$NAME" --details | awk 'NR>2 && $4!="" && $4!="-" {print $4}')
[ "${#DISKS[@]}" -ge 1 ] || die "no disks found"
for d in "${DISKS[@]}"; do
  case "$d" in
    "$DIR/$NAME.qcow2"|"$DIR/$NAME-seed.iso") ;;
    *) die "unexpected disk $d; refusing" ;;
  esac
  [ ! -L "$d" ] || die "disk $d is a symlink"
done
virsh -c "$CONNECT" destroy "$NAME" >/dev/null 2>&1 || true
virsh -c "$CONNECT" undefine "$NAME" --nvram >/dev/null 2>&1 || virsh -c "$CONNECT" undefine "$NAME" >/dev/null
for d in "${DISKS[@]}"; do rm -f -- "$d"; done
rm -f -- "$IDFILE"
if [ "$PURGE" = 1 ]; then rm -f -- "$DIR/$IMG"; rmdir -- "$DIR" 2>/dev/null || true; fi
echo "removed $NAME and its disks${PURGE:+}; base image $( [ "$PURGE" = 1 ] && echo removed || echo kept)"
