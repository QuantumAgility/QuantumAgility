#!/usr/bin/env python3
"""Effective compose yapılandırmasında scanner'ın kapalı olduğunu doğrular.

Girdi: `docker compose ... config --format json` çıktısı (stdin).
Çıktı: yalnızca servis adları ve QA_ACTIVE_SCANNER değerleri; secret içeren
alanlar (environment'ın geri kalanı, command) hiçbir zaman yazdırılmaz.
Çıkış kodu 0 → scanner servisi yok; init, web ve worker tanımlı ve hepsinde
QA_ACTIVE_SCANNER=0. Beklenmeyen her girdi (geçersiz JSON, eksik servis,
okunamayan environment) başarısızlık sayılır (fail-closed).
"""
import json
import sys

REQUIRED_SERVICES = ("init", "web", "worker")
# Remote tarama bileşenleri (v0.18.2): varsayılan yapılandırmada hiçbiri bulunmamalıdır
REMOTE_SERVICES = ("scanner", "probe", "probe-net", "redis-scanner")


def _environment(service):
    # Compose JSON çıktısı environment'ı sözlük olarak verir; liste biçimi de kabul edilir.
    # Başka bir biçim None döndürür ve çağıran taraf bunu hata sayar.
    env = service.get("environment")
    if env is None:
        return {}
    if isinstance(env, dict):
        return env
    if isinstance(env, list) and all(isinstance(item, str) for item in env):
        return dict(item.split("=", 1) if "=" in item else (item, None) for item in env)
    return None


def check(config):
    """(rapor satırları, sorunlar) döndürür; sorun listesi boşsa scanner kapalıdır."""
    lines, problems = [], []
    services = config.get("services") if isinstance(config, dict) else None
    if not isinstance(services, dict):
        return lines, ["compose config has no services mapping"]
    for name in REMOTE_SERVICES:
        if name in services:
            problems.append(f"{name} service is enabled (remote-scanner profile active)")
    for name in REQUIRED_SERVICES:
        service = services.get(name)
        if not isinstance(service, dict):
            problems.append(f"{name}: service missing from effective config")
            continue
        env = _environment(service)
        if env is None:
            problems.append(f"{name}: environment has an unexpected format")
            continue
        value = env.get("QA_ACTIVE_SCANNER")
        lines.append(f"{name}: QA_ACTIVE_SCANNER={value}")
        if value != "0":
            problems.append(f"{name}: QA_ACTIVE_SCANNER is {value!r}, expected '0'")
    lines.append("services: " + " ".join(sorted(str(s) for s in services)))
    return lines, problems


def main():
    try:
        config = json.load(sys.stdin)
    except (ValueError, UnicodeDecodeError) as exc:
        print(f"FAIL: compose config is not valid JSON ({type(exc).__name__})")
        return 1
    lines, problems = check(config)
    for line in lines:
        print(line)
    for problem in problems:
        print("FAIL:", problem)
    if problems:
        return 1
    print("scanner off: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
