#!/usr/bin/env python3
"""VM içinde (root) nftables sözdizimi ve kernel uyumluluğu: gerçek ruleset'ler geçici bir ağ
namespace'inde yüklenir, okunur ve silinir; VM'in kök namespace'ine dokunulmaz.

Kullanım (VM'de): sudo python3 -I qa_fwlab_syntax.py <src-dir> <netns-image>
"""
import json
import subprocess
import sys

sys.path.insert(0, sys.argv[1])
from egress_policy import (EgressPolicy, HOST_TABLE, NETNS_TABLE, render_create, render_elements,
                           render_host_table, render_netns_table)
import ipaddress

SRC, IMAGE = sys.argv[1], sys.argv[2]
NS = "qa-syntax"
POLICY = EgressPolicy({"schema": "qa-egress-policy-1", "scan_subnet": "10.250.12.0/28", "probe_ip": "10.250.12.2",
                       "backend_subnet": "10.250.10.0/24", "frontend_subnet": "10.250.11.0/24", "uplink_interfaces": ["fxg0"],
                       "protected_networks": [{"network": "192.168.77.240/28", "label": "lab router"}],
                       "private_target_networks": ["192.168.77.0/24"], "job_ttl_seconds": 30, "max_approval_days": 30})
results = []


def run(args, text=None):
    return subprocess.run(args, input=text, capture_output=True, text=True)


def check(name, ok, detail=""):
    results.append({"check": name, "ok": bool(ok), "detail": detail[:300]})
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail[:200]}" if detail and not ok else ""))


run(["ip", "netns", "del", NS])
run(["ip", "netns", "add", NS])
try:
    ns = ["ip", "netns", "exec", NS]
    nft_version = run(["nft", "--version"]).stdout.strip()
    host_text = render_create(render_host_table(POLICY), f"inet {HOST_TABLE}")
    p = run([*ns, "nft", "-c", "-f", "-"], host_text)
    check(f"host table: nft -c ({nft_version})", p.returncode == 0, p.stderr)
    p = run([*ns, "nft", "-f", "-"], host_text)
    check("host table: load into kernel", p.returncode == 0, p.stderr)
    listed = run([*ns, "nft", "list", "table", "inet", HOST_TABLE]).stdout
    check("host table: ct original proto-dst concatenation accepted by kernel",
          "ct original ip daddr . ct original proto-dst != @allow" in listed, listed[-400:])
    check("host table: no established/related in loaded ruleset", "established" not in listed and "related" not in listed)
    p = run([*ns, "nft", "-f", "-"], host_text)
    check("host table: atomic re-create is idempotent", p.returncode == 0, p.stderr)
    add = render_elements(f"inet {HOST_TABLE}", [(ipaddress.IPv4Address("44.31.0.10"), 443, 30), (ipaddress.IPv4Address("192.168.77.10"), 2222, 30)])
    p = run([*ns, "nft", "-f", "-"], add)
    check("host table: add elements with timeout", p.returncode == 0, p.stderr)
    els = json.loads(run([*ns, "nft", "-j", "list", "set", "inet", HOST_TABLE, "allow"]).stdout)
    elem = [e for i in els["nftables"] if "set" in i for e in i["set"].get("elem", [])]
    check("host table: elements present with timeout/expires", len(elem) == 2 and all("timeout" in e["elem"] for e in elem), json.dumps(elem)[:300])
    p = run([*ns, "nft", "-f", "-"], render_elements(f"inet {HOST_TABLE}", [(ipaddress.IPv4Address("44.31.0.10"), 443, 1)], delete=True))
    check("host table: delete element", p.returncode == 0, p.stderr)
    p = run([*ns, "nft", "-f", "-"], render_elements(f"inet {HOST_TABLE}", [(ipaddress.IPv4Address("8.8.8.8"), 443, 1)], delete=True))
    check("host table: deleting a missing element fails (helper tolerates it)", p.returncode != 0)
    p = run([*ns, "nft", "-f", "-"], "add element inet quantumagility allow { 1.1.1.1 . 443 timeout 181s; flush ruleset }\n")
    check("negative control: malformed statement rejected", p.returncode != 0)
    # probe-net image (nft 1.1.3): kendi namespace'inde committed qa_netns.nft
    p = run(["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--entrypoint", "sh", IMAGE,
             "-c", "nft --version && nft -c -f /etc/qa-netns/qa_netns.nft && nft -f /etc/qa-netns/qa_netns.nft && nft list table inet qa_netns"])
    check("netns table: nft -c + load in probe-net image", p.returncode == 0 and "policy drop" in p.stdout, p.stderr or p.stdout[-300:])
    check("netns table: image nft version", "v1.1.3" in p.stdout, p.stdout.splitlines()[0] if p.stdout else "")
    p = run(["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--entrypoint", "nft", IMAGE, "-f", "/etc/qa-netns/qa_netns.nft"])
    check("negative control: without CAP_NET_ADMIN the table cannot be loaded", p.returncode != 0, p.stderr)
    netns_text = render_create(render_netns_table(), f"inet {NETNS_TABLE}")
    p = run([*ns, "nft", "-f", "-"], netns_text)
    check("netns table: also loads with host nft", p.returncode == 0, p.stderr)
finally:
    run(["ip", "netns", "del", NS])
    gone = run(["ip", "netns", "list"]).stdout
    check("scratch namespace removed", NS not in gone)
print(json.dumps({"syntax_failures": sum(1 for r in results if not r["ok"]), "results": results}))
sys.exit(1 if any(not r["ok"] for r in results) else 0)
