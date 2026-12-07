"""Application-policy checked standalone scans; no kernel isolation claim."""
import os
import time
from datetime import datetime, timezone

from assessment import assess
from evidence_bundle import read
from netpolicy import load_policy, check_target, policy_record
from scanner import VERSION, tls_scan, ssh_scan
from sni import normalize_server_name
from sshkeys import canonical_host_key, known_hosts_file
from strict_json import strict_loads
from contextlib import nullcontext


def scan(protocol, target, port, *, policy_path, authorized=False,
         allow_private=False, server_name=None, ssh_host_key=None):
    if os.environ.get("QA_SCANNER_WORKER") == "1":
        raise ValueError("standalone API is not available in managed scanner workers")
    if authorized is not True:
        raise ValueError("explicit target authorization is required")
    if protocol not in ("tls", "ssh"):
        raise ValueError("unsupported protocol")
    if protocol == "tls" and ssh_host_key is not None:
        raise ValueError("SSH host key is not valid for TLS")
    if protocol == "ssh" and server_name is not None:
        raise ValueError("SNI is not valid for SSH")
    policy = load_policy(policy_path)
    decision = check_target(target, port, policy, allow_private=allow_private)
    ip = str(decision.address)
    deadline = time.monotonic() + 140
    if protocol == "tls":
        result = tls_scan(ip, port, server_name=normalize_server_name(server_name), deadline=deadline)
    else:
        key = canonical_host_key(ssh_host_key) if ssh_host_key is not None else None
        with known_hosts_file(ip, port, key) if key else nullcontext() as path:
            result = ssh_scan(ip, port, known_hosts=path, deadline=deadline)
    return {"version": VERSION, "timestamp": datetime.now(timezone.utc).isoformat(),
            "mode": protocol, "target": ip, "port": port,
            "execution_context": "standalone",
            "network_policy": {**policy_record(policy), "address_class": decision.category,
                               "private_approved": allow_private},
            "result": result}


def assess_file(path):
    report = strict_loads(read(path))
    if not isinstance(report, dict):
        raise ValueError("report must be a JSON object")
    return assess(report)
