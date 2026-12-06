#!/usr/bin/env python3
"""Effective compose yapılandırmasında scanner'ın kapalı olduğunu doğrular.

Girdi: `docker compose ... config --format json` çıktısı (stdin).
Çıktı: yalnızca servis adları ve QA_ACTIVE_SCANNER değerleri; secret içeren
alanlar (environment'ın geri kalanı, command) hiçbir zaman yazdırılmaz.
Çıkış kodu 0 → scanner servisi yok ve web/worker/init için QA_ACTIVE_SCANNER=0.
"""
import json
import sys


def main():
    services = json.load(sys.stdin).get("services", {})
    problems = []
    if "scanner" in services:
        problems.append("scanner service is enabled (remote-scanner profile active)")
    for name in ("init", "web", "worker"):
        env = services.get(name, {}).get("environment") or {}
        value = env.get("QA_ACTIVE_SCANNER")
        print(f"{name}: QA_ACTIVE_SCANNER={value}")
        if value != "0":
            problems.append(f"{name}: QA_ACTIVE_SCANNER is {value!r}, expected '0'")
    print("services:", " ".join(sorted(services)))
    for p in problems:
        print("FAIL:", p)
    if problems:
        return 1
    print("scanner off: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
