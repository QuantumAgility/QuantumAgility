"""Probe entegrasyon testi istemcisi (yalnızca izole fixture ortamı için).

Worker ile aynı kod yolunu (probe_ipc.request_probe) kullanır. Ortam değişkenleriyle yönetilir
ve tek satırlık JSON özet yazar; ham evidence yazdırılmaz.
CASE=probe  → doğrulanmış probe isteği
CASE=raw    → RAW_HEX baytlarını doğrudan gönderir ve yanıt çerçevesini okur
CASE=connect → yalnızca bağlantı + geçerli çerçeve (yetkisiz istemci testleri)
"""
import json
import os
import socket
import sys
import time

sys.path.insert(0, "/app")
from netpolicy import load_policy
from probe_ipc import (MAX_RESPONSE, SOCKET_PATH, ProbeError, encode, receive, request_probe, send)
from sshkeys import canonical_host_key


def build_request(policy):
    key, fingerprint = "", ""
    if os.environ.get("KEY"):
        canonical = canonical_host_key(os.environ["KEY"])
        key, fingerprint = canonical.openssh, canonical.fingerprint
    return {"job_id": int(os.environ["JOB"]), "mode": os.environ.get("MODE", "tls"), "ip": os.environ["IP"],
            "port": int(os.environ["PORT"]), "server_name": os.environ.get("SNI", ""), "ssh_host_key": key,
            "ssh_host_key_sha256": fingerprint, "policy_sha256": policy.sha256,
            "allow_private": os.environ.get("PRIVATE", "1") == "1"}


def summarize(mode, result):
    if mode == "ssh":
        return {k: result[k] for k in ("negotiated_kex", "host_key_status", "host_key_verified", "status", "user_authenticated")}
    return {"sni": result["sni"], "baseline_established": result["baseline"]["established"],
            "groups": {g["requested_group"]: g["status"] for g in result["groups"]},
            "trust_verified": result["certificate"]["trust_verified"],
            "deadline_markers": sum(1 for g in result["groups"] if g["evidence"]["output"] == "probe deadline exceeded")}


def main():
    case = os.environ["CASE"]
    out = {"case": case, "job": os.environ.get("JOB")}
    start = time.monotonic()
    try:
        policy = load_policy(os.environ.get("POLICY", "/etc/qa/policy.json"))
        if case == "probe":
            request = build_request(policy)
            report = request_probe(request, policy=policy, address_class=os.environ.get("CLASS", "private"),
                                   timeout=float(os.environ.get("TIMEOUT", "140")))
            out.update(ok=True, summary=summarize(request["mode"], report["result"]),
                       kernel_enforcement=report["network_policy"]["kernel_enforcement"])
        elif case in ("raw", "connect"):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(10)
                sock.connect(SOCKET_PATH)
                if case == "raw":
                    sock.sendall(bytes.fromhex(os.environ["RAW_HEX"]))
                else:
                    send(sock, build_request(policy), 16384, time.monotonic() + 5)
                try:
                    out.update(ok=True, reply=receive(sock, MAX_RESPONSE, time.monotonic() + 10))
                except ValueError as exc:
                    out.update(ok=False, error="ValueError", msg=str(exc)[:80])
        else:
            raise SystemExit("unknown CASE")
    except ProbeError as exc:
        out.update(ok=False, error="ProbeError", code=exc.code)
    except Exception as exc:
        out.update(ok=False, error=type(exc).__name__, msg=str(exc)[:120])
    out["elapsed_s"] = round(time.monotonic() - start, 2)
    print(json.dumps(out, sort_keys=True))


if __name__ == "__main__":
    main()
