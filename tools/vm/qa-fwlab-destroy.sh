#!/usr/bin/env bash
# Laboratuvar VM'ini ve yalnızca onun disklerini siler. ONAY OLMADAN ÇALIŞTIRILMAZ.
set -euo pipefail
NAME=qa-fwlab-01
DIR=/var/lib/libvirt/images/qa-fwlab
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 2; }
virsh -c qemu:///system dominfo "$NAME" >/dev/null 2>&1 || { echo "$NAME not found" >&2; exit 3; }
virsh -c qemu:///system destroy "$NAME" 2>/dev/null || true
virsh -c qemu:///system undefine "$NAME" --nvram 2>/dev/null || virsh -c qemu:///system undefine "$NAME"
rm -f "$DIR/$NAME.qcow2" "$DIR/$NAME-seed.iso" "$DIR/user-data" "$DIR/meta-data"
echo "removed $NAME (base image kept in $DIR)"
