#!/usr/bin/env python3
"""Effective compose yapılandırmasında broker (Redis) kimlik ayrımını doğrular (remote-scanner profili açık).

Girdi: `docker compose ... --profile remote-scanner config --format json` (stdin). Kontroller:
- Redis komut satırında ve healthcheck'te parola/kimlik yoktur (`--requirepass`, `-a`, `--pass`, `--user`,
  `REDISCLI_AUTH`, URL içinde kimlik); kimlikler yalnızca ACL secret dosyasındadır.
- Hiçbir servisin ortamında broker URL'si veya Redis parolası yoktur; URL'ler secret dosyalarından okunur.
- Secret ataması tam olarak beklenen kümedir: redis ← lab ACL; redis-scanner ← scanner ACL; web ← iki
  üretici; worker ← lab tüketicisi; scanner ← scanner tüketicisi; diğer servisler hiçbir broker/ACL secret'ı almaz.
- Probe ve probe-net: secret yok; veritabanı, Django veya broker değişkeni yok; probe-net yalnızca scan ağında.
- Celery worker'ları pub/sub kullanan mingle/gossip/heartbeat olmadan çalışır (ACL kanal izni vermez).
Değerler (parolalar, URL'ler) hiçbir zaman yazdırılmaz.
"""
import json
import re
import sys

EXPECTED = {
    "redis": {"redis-lab-acl"},
    "redis-scanner": {"redis-scanner-acl"},
    "web": {"broker-lab-web", "broker-scanner-web"},
    "worker": {"broker-lab-worker"},
    "scanner": {"broker-scanner-worker"},
}
BROKER_SECRETS = set().union(*EXPECTED.values())
REDIS_SERVICES = ("redis", "redis-scanner")
WORKERS = ("worker", "scanner")
PUBSUB_OFF = ("--without-mingle", "--without-gossip", "--without-heartbeat")
CRED_ARG = re.compile(r"(^|\s)(--requirepass|--masterauth|--masteruser|-a|--pass|--user|--askpass)(\s|=|$)|REDISCLI_AUTH|redis://[^/\s]*@")
URL_WITH_CREDS = re.compile(r"rediss?://[^/\s]*@")
PROBE_FORBIDDEN_ENV = re.compile(r"SECRET|PASSWORD|BROKER|REDIS|POSTGRES|DJANGO|QA_DB_")


def _secrets(svc):
    out = set()
    for s in svc.get("secrets") or []:
        out.add(s if isinstance(s, str) else s.get("source"))
    return out


def _env(svc):
    env = svc.get("environment") or {}
    if isinstance(env, list):
        env = dict(e.split("=", 1) if "=" in e else (e, "") for e in env)
    return env if isinstance(env, dict) else None


def _words(value):
    if isinstance(value, list):
        return " ".join(str(v) for v in value)
    return str(value or "")


def check(config):
    problems = []
    services = config.get("services") if isinstance(config, dict) else None
    if not isinstance(services, dict):
        return ["compose config has no services mapping"]
    for name in (*EXPECTED, "probe", "probe-net"):
        if name not in services:
            problems.append(f"{name}: missing (run with --profile remote-scanner)")
    for name, svc in sorted(services.items()):
        env = _env(svc)
        if env is None:
            problems.append(f"{name}: environment has an unexpected format")
            continue
        for key, value in env.items():
            if key in ("QA_BROKER_URL", "QA_SCANNER_BROKER_URL", "QA_REDIS_PASSWORD") or URL_WITH_CREDS.search(str(value or "")):
                problems.append(f"{name}: broker credential in environment ({key})")
        got = _secrets(svc) & (BROKER_SECRETS | {"redis-lab-acl", "redis-scanner-acl"})
        want = EXPECTED.get(name, set())
        if got != want:
            problems.append(f"{name}: broker/ACL secrets {sorted(got)} != expected {sorted(want)}")
    for name in REDIS_SERVICES:
        svc = services.get(name) or {}
        if CRED_ARG.search(_words(svc.get("command")) + " " + _words(svc.get("entrypoint"))):
            problems.append(f"{name}: credential option on the command line")
        if CRED_ARG.search(_words((svc.get("healthcheck") or {}).get("test"))):
            problems.append(f"{name}: credential in healthcheck")
    for name in WORKERS:
        cmd = (services.get(name) or {}).get("command") or []
        missing = [f for f in PUBSUB_OFF if f not in cmd]
        if missing:
            problems.append(f"{name}: worker must run with {' '.join(missing)}")
    for name in ("probe", "probe-net"):
        svc = services.get(name) or {}
        if svc.get("secrets"):
            problems.append(f"{name}: has secrets")
        env = _env(svc) or {}
        bad = sorted(k for k in env if PROBE_FORBIDDEN_ENV.search(k))
        if bad:
            problems.append(f"{name}: credential/database variables {bad}")
    nets = (services.get("probe-net") or {}).get("networks") or {}
    if set(nets) != {"scan"}:
        problems.append("probe-net: must be attached only to the scan network")
    return problems


def main():
    try:
        problems = check(json.load(sys.stdin))
    except ValueError:
        problems = ["input is not JSON"]
    for p in problems:
        print("FAIL:", p)
    if not problems:
        print("broker isolation: ok")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
