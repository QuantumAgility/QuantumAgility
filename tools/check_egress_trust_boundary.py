#!/usr/bin/env python3
"""Effective compose yapılandırmasında egress güven sınırını doğrular (profil açıkken çalıştırılır).

Girdi: `docker compose ... --profile remote-scanner config --format json` (stdin). Kontroller:
- Hiçbir container operatör onaylarını, helper durumunu/kodunu veya Docker socket'ini mount etmez.
- Worker'ın yazabildiği tek host yolu kendi istek spool'udur; ack dizini read-only'dir.
- Helper durum dizinini yalnızca probe, read-only olarak görür.
- privileged yoktur; NET_ADMIN yalnızca probe-net'tedir; probe capability'sizdir.
Secret içeren alanlar yazdırılmaz.
"""
import json
import sys

FORBIDDEN = ("/etc/quantumagility", "/var/lib/qa-egress", "/usr/local/lib/quantumagility-egress",
             "/var/run/docker.sock", "/run/docker.sock", "/run/qa-egress-helper.lock")
SPOOL = "/var/lib/quantumagility/egress/requests"
ACKS = "/var/lib/quantumagility/egress/acks"
STATUS = "/var/lib/quantumagility/egress-status"


def check(config):
    problems = []
    services = config.get("services", {})
    for name, svc in sorted(services.items()):
        for v in svc.get("volumes") or []:
            source, ro = str(v.get("source", "")), bool(v.get("read_only"))
            if v.get("type") == "bind":
                if any(source == f or source.startswith(f + "/") for f in FORBIDDEN):
                    problems.append(f"{name}: mounts {source}")
                if source == SPOOL and name != "scanner":
                    problems.append(f"{name}: mounts the worker spool")
                if source == ACKS and not ro:
                    problems.append(f"{name}: ack directory writable")
                if source == STATUS and (name != "probe" or not ro):
                    problems.append(f"{name}: helper status mounted (only probe, read-only)")
                if not ro and source not in (SPOOL,):
                    problems.append(f"{name}: writable host bind {source}")
        if svc.get("privileged"):
            problems.append(f"{name}: privileged")
        caps = set(svc.get("cap_add") or [])
        if caps and (name != "probe-net" or caps != {"NET_ADMIN"}):
            problems.append(f"{name}: cap_add {sorted(caps)}")
        if name in ("probe", "probe-net", "scanner") and svc.get("cap_drop") != ["ALL"]:
            problems.append(f"{name}: cap_drop must be ALL")
    for required in ("scanner", "probe", "probe-net"):
        if required not in services:
            problems.append(f"{required}: missing (run with --profile remote-scanner)")
    return problems


def main():
    problems = check(json.load(sys.stdin))
    for p in problems:
        print("FAIL:", p)
    if not problems:
        print("egress trust boundary: ok")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
