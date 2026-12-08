"""JSON stdout, diagnostics stderr, nonzero exit on rejected operations."""
import argparse
import json
import sys
from subprocess import SubprocessError
from . import __version__
from .core import scan, assess_file
from evidence_bundle import verify as verify_legacy
from pq_signing import verify, POLICIES
from evidence_errors import VerifierFailure


def main(argv=None):
    parser = argparse.ArgumentParser(prog="quantumagility")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("version")
    sub.add_parser("cbom-runtime")
    mon = sub.add_parser("monitor")
    for arg in ("previous","current","policy"):
        mon.add_argument(arg)
    sub.add_parser("cbom-fleet").add_argument("file")
    drift = sub.add_parser("cbom-diff")
    drift.add_argument("before")
    drift.add_argument("after")
    scans = sub.add_parser("scan").add_subparsers(dest="protocol", required=True)
    for protocol, port in (("tls", 443), ("ssh", 22)):
        p = scans.add_parser(protocol)
        p.add_argument("--target", required=True, help="authorized pinned IPv4 address")
        p.add_argument("--port", type=int, default=port)
        p.add_argument("--network-policy", required=True)
        p.add_argument("--authorized", action="store_true")
        p.add_argument("--allow-private", action="store_true")
        if protocol == "tls":
            p.add_argument("--server-name")
        else:
            p.add_argument("--ssh-host-key", help="trusted OpenSSH public key text")
    sub.add_parser("assess").add_argument("report")
    policy = sub.add_parser("readiness-policy")
    policy.add_argument("report")
    policy.add_argument("policy")
    profile = sub.add_parser("profile")
    profile.add_argument("report")
    profile.add_argument("name")
    sub.add_parser("cbom-certificates").add_argument("file")
    cb = sub.add_parser("cbom")
    cb.add_argument("report")
    cb.add_argument("--format", choices=("native", "cyclonedx"), default="native")
    v = sub.add_parser("verify")
    v.add_argument("bundle")
    v.add_argument("--ed")
    v.add_argument("--pq")
    v.add_argument("--accept", choices=POLICIES, action="append")
    v.add_argument("--legacy", action="store_true")
    for name in ("dsse-sign", "dsse-verify", "cbom-sign", "cbom-verify"):
        d = sub.add_parser(name)
        d.add_argument("file")
        d.add_argument("--ed", required=True)
        d.add_argument("--pq", required=True)
    a = parser.parse_args(argv)
    try:
        if a.command == "version":
            result = {"version": __version__}
        elif a.command in ("cbom-fleet", "cbom-diff"):
            from .fleet_cbom import aggregate, compare
            from evidence_bundle import read
            from strict_json import strict_loads
            result = aggregate(strict_loads(read(a.file))) if a.command == "cbom-fleet" else compare(strict_loads(read(a.before)), strict_loads(read(a.after)))
        elif a.command == "monitor":
            from .monitoring import monitor
            from evidence_bundle import read
            from strict_json import strict_loads
            result = monitor(*(strict_loads(read(p)) for p in (a.previous,a.current,a.policy)))
        elif a.command == "cbom-runtime":
            from .dependencies import inventory
            result = inventory()
        elif a.command == "scan":
            result = scan(a.protocol, a.target, a.port, policy_path=a.network_policy,
                          authorized=a.authorized, allow_private=a.allow_private,
                          server_name=getattr(a, "server_name", None),
                          ssh_host_key=getattr(a, "ssh_host_key", None))
        elif a.command == "cbom-certificates":
            from .cbom import certificate_inventory
            from evidence_bundle import read
            result = certificate_inventory(read(a.file))
        elif a.command == "cbom":
            from .cbom import inventory, cyclonedx
            from evidence_bundle import read
            from strict_json import strict_loads
            result = (cyclonedx if a.format == "cyclonedx" else inventory)(strict_loads(read(a.report)))
        elif a.command in ("readiness-policy", "profile"):
            from evidence_bundle import read
            from strict_json import strict_loads
            doc = strict_loads(read(a.report))
            if a.command == "profile":
                from .profiles import evaluate
                result = evaluate(doc, a.name)
            else:
                from .readiness_policy import evaluate
                result = evaluate(doc, strict_loads(read(a.policy)))
        elif a.command == "assess":
            result = assess_file(a.report)
        elif a.command in ("dsse-sign", "dsse-verify", "cbom-sign", "cbom-verify"):
            from .dsse import sign_report, verify_report, sign_cbom, verify_cbom
            from evidence_bundle import read
            from strict_json import strict_loads
            doc = strict_loads(read(a.file))
            keys = {"Ed25519": a.ed, "ML-DSA-65": a.pq}
            result = {"dsse-sign":sign_report,"dsse-verify":verify_report,"cbom-sign":sign_cbom,"cbom-verify":verify_cbom}[a.command](doc, keys)
        elif a.legacy:
            if not a.ed or a.pq or a.accept:
                raise ValueError("legacy verification requires only --ed")
            result = verify_legacy(a.bundle, a.ed, allow_legacy=True)
        else:
            keys = {k: v for k, v in (("Ed25519", a.ed), ("ML-DSA-65", a.pq)) if v}
            result = verify(a.bundle, keys, accepted_policies=frozenset(a.accept or ["dual-v1"]))
        print(json.dumps(result, indent=2, allow_nan=False))
        return 0
    except (ValueError, OSError, RuntimeError, KeyError, TypeError, AttributeError, SubprocessError) as exc:
        print(json.dumps({"error": type(exc).__name__}), file=sys.stderr)
        return 3 if isinstance(exc, (VerifierFailure, OSError, SubprocessError)) else 2
