import argparse
import json
import re
import subprocess
from datetime import datetime, timezone

VERSION = "0.1.0"
HYBRID_SSH = ("sntrup761x25519-sha512@openssh.com", "sntrup761x25519-sha512", "mlkem768x25519-sha256")

def run(args, timeout=12):
    try:
        p = subprocess.run(args, input="", capture_output=True, text=True, timeout=timeout)
        return {"exit": p.returncode, "output": p.stdout + p.stderr}
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"exit": None, "output": str(e)}

def host():
    ssh = run(["ssh", "-Q", "kex"])
    return {"openssl": run(["openssl", "version"]), "ssh": run(["ssh", "-V"]),
            "client_hybrid_kex": [x for x in ssh["output"].splitlines() if x in HYBRID_SSH],
            "kem_inventory": run(["openssl", "list", "-kem-algorithms"])}

def ssh_scan(target, port):
    # No credentials, no host key persistence, no authentication attempt.
    r = run(["ssh", "-F", "/dev/null", "-vv", "-oBatchMode=yes",
             "-oConnectTimeout=5", "-oStrictHostKeyChecking=yes",
             "-oUserKnownHostsFile=/dev/null", "-oGlobalKnownHostsFile=/dev/null",
             "-oPreferredAuthentications=none", "-p", str(port), "--", target])
    m = re.search(r"debug1: kex: algorithm: (\S+)", r["output"])
    alg = m.group(1) if m else None
    return {"negotiated_kex": alg, "status": "hybrid_selected" if alg in HYBRID_SSH else "classical_selected" if alg else "unknown",
            "authenticated": False, "evidence": r}

def tls_scan(target, port, openssl="openssl"):
    endpoint = f"[{target}]:{port}" if ":" in target else f"{target}:{port}"
    args = [openssl, "s_client", "-connect", endpoint, "-servername", target, "-tls1_3", "-brief"]
    baseline = run(args)
    hybrid = run(args + ["-groups", "X25519MLKEM768"])
    def established(r):
        return "CONNECTION ESTABLISHED" in r["output"] and "TLSv1.3" in r["output"]
    unsupported = bool(re.search(r"cannot be set|unknown group|invalid group|group.*not supported", hybrid["output"], re.I))
    return {"baseline_established": established(baseline),
            "hybrid_status": "hybrid_handshake_observed" if established(hybrid) else "scanner_unsupported" if unsupported else "unknown",
            "certificate_trust_verified": False, "baseline": baseline, "hybrid": hybrid}

def main():
    p = argparse.ArgumentParser(description="Authorized targets only; read-only diagnostic scanner")
    p.add_argument("mode", choices=["host", "tls", "ssh"])
    p.add_argument("--target", default="localhost")
    p.add_argument("--port", type=int)
    p.add_argument("--openssl", default="openssl")
    a = p.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}", a.target):
        p.error("invalid target")
    if a.port is not None and not 1 <= a.port <= 65535:
        p.error("invalid port")
    result = host() if a.mode == "host" else tls_scan(a.target, a.port or 443, a.openssl) if a.mode == "tls" else ssh_scan(a.target, a.port or 22)
    print(json.dumps({"version": VERSION, "timestamp": datetime.now(timezone.utc).isoformat(), "mode": a.mode, "target": a.target, "result": result}, indent=2))

if __name__ == "__main__":
    main()
