"""Kernel egress mantığı: politika, hedef doğrulama, ruleset, root helper ve worker istemcisi.

Root ve kernel gerektiren komutlar sahte bir runner ile simüle edilir; gerçek nftables davranışı
(paket yolu, timeout, conntrack) izole VM testlerindedir (docs/network-enforcement.md, T1–T30).
"""
import copy
import fcntl
import ipaddress
import json
import os
import re
import secrets
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import egress_client
import egress_policy as ep
import probe_service
from egress_policy import EgressError, EgressPolicy, HostState, validate_target
from tools import qa_egress_helper as qh

REPO = Path(__file__).resolve().parent.parent
POLICY = {"schema": ep.POLICY_SCHEMA, "scan_subnet": "10.250.12.0/28", "probe_ip": "10.250.12.2",
          "backend_subnet": "10.250.10.0/24", "frontend_subnet": "10.250.11.0/24", "uplink_interfaces": ["uplink0"],
          "protected_networks": [{"network": "192.168.77.0/28", "label": "lan infrastructure"}],
          "private_target_networks": ["192.168.77.0/24"], "job_ttl_seconds": 180, "max_approval_days": 30}


def routes(ip):
    ip = ipaddress.ip_address(ip)
    if ip in ipaddress.ip_network("172.17.0.0/16"):
        return ("unicast", "docker0")
    if ip in ipaddress.ip_network("10.99.20.0/24"):
        return ("unicast", "zt0")
    if ip.is_loopback:
        return ("local", "lo")
    if ip in ipaddress.ip_network("203.0.0.0/16"):
        return ("blackhole", None)
    return ("unicast", "uplink0")


def host_state(extra_docker=()):
    return HostState({ipaddress.ip_address("192.168.77.20"), ipaddress.ip_address("10.99.20.5"), ipaddress.ip_address("172.17.0.1")},
                     {"uplink0": [ipaddress.ip_network("192.168.77.0/24")], "zt0": [ipaddress.ip_network("10.99.20.0/24")],
                      "docker0": [ipaddress.ip_network("172.17.0.0/16")]},
                     [ipaddress.ip_network("172.17.0.0/16"), *extra_docker], routes, {ipaddress.ip_address("192.168.77.1")})


class PolicyTests(unittest.TestCase):
    def test_example_and_reference_policies_parse(self):
        EgressPolicy(copy.deepcopy(POLICY))
        EgressPolicy(json.loads((REPO / "deploy/egress-policy.example.json").read_text()))

    def test_invalid_policies(self):
        cases = {"unknown field": {"extra": 1}, "public subnet": {"scan_subnet": "8.8.8.0/28"},
                 "overlap": {"backend_subnet": "10.250.12.0/24"}, "probe outside": {"probe_ip": "10.250.11.2"},
                 "probe network address": {"probe_ip": "10.250.12.0"}, "noncanonical": {"probe_ip": "10.250.012.2"},
                 "bad uplink": {"uplink_interfaces": ["eth0; rm -rf"]}, "no uplink": {"uplink_interfaces": []},
                 "ttl too long": {"job_ttl_seconds": 181}, "ttl bool": {"job_ttl_seconds": True},
                 "private public": {"private_target_networks": ["8.8.8.0/24"]},
                 "private overlaps qa": {"private_target_networks": ["10.250.0.0/16"]}, "schema": {"schema": "x"}}
        for name, change in cases.items():
            with self.subTest(case=name), self.assertRaises(EgressError):
                EgressPolicy({**copy.deepcopy(POLICY), **change})


class TargetTests(unittest.TestCase):
    def setUp(self):
        self.policy, self.host = EgressPolicy(copy.deepcopy(POLICY)), host_state()

    def test_global_and_approved_lan_target(self):
        self.assertEqual(validate_target("9.9.9.9", 443, self.policy, self.host)[1], 443)
        validate_target("192.168.77.50", 22, self.policy, self.host)

    def test_rejections(self):
        cases = {"127.0.0.1": "never_range", "169.254.169.254": "never_range", "100.64.1.1": "never_range",
                 "224.0.0.1": "never_range", "198.51.100.1": "never_range", "0.0.0.0": "never_range",
                 "168.63.129.16": "never_range", "192.168.77.5": "protected_network", "10.250.12.5": "qa_subnet",
                 "10.250.10.3": "qa_subnet", "192.168.77.10": "protected_network", "192.168.77.20": "host_address", "172.17.0.5": "docker_subnet",
                 "10.1.2.3": "private_not_allowed", "10.99.20.9": "private_not_allowed",
                 "192.168.77.255": "local_network", "203.0.5.5": "route_not_uplink"}
        for ip, code in cases.items():
            with self.subTest(ip=ip), self.assertRaises(EgressError) as ctx:
                validate_target(ip, 443, self.policy, self.host)
            self.assertEqual(ctx.exception.code, code, ip)

    def test_gateway_and_non_uplink_routes(self):
        policy = EgressPolicy({**copy.deepcopy(POLICY), "protected_networks": []})
        with self.assertRaises(EgressError) as ctx:
            validate_target("192.168.77.1", 443, policy, self.host)
        self.assertEqual(ctx.exception.code, "gateway_address")
        policy = EgressPolicy({**copy.deepcopy(POLICY), "private_target_networks": ["10.99.20.0/24"]})
        with self.assertRaises(EgressError) as ctx:
            validate_target("10.99.20.9", 22, policy, self.host)
        self.assertEqual(ctx.exception.code, "local_network")

    def test_new_docker_subnet_blocks_existing_target(self):
        # T24 mantığı: hedef daha sonra oluşturulan bir Docker ağının içinde kalırsa reddedilir
        host = host_state(extra_docker=[ipaddress.ip_network("192.168.77.48/28")])
        with self.assertRaises(EgressError) as ctx:
            validate_target("192.168.77.50", 22, self.policy, host)
        self.assertEqual(ctx.exception.code, "docker_subnet")

    def test_input_forms(self):
        for ip, port in (("010.1.1.1", 443), ("9.9.9.9 ", 443), ("::1", 443), ("example.com", 443), (9, 443),
                         ("9.9.9.9", True), ("9.9.9.9", 0), ("9.9.9.9", 65536), ("9.9.9.9", "443"),
                         ("1.1.1.1; flush ruleset", 443)):
            with self.subTest(ip=ip, port=port), self.assertRaises(EgressError):
                validate_target(ip, port, self.policy, self.host)


class RulesetTests(unittest.TestCase):
    def setUp(self):
        self.policy = EgressPolicy(copy.deepcopy(POLICY))
        self.host = ep.render_host_table(self.policy)
        self.netns = ep.render_netns_table()

    def chain(self, text, name):
        return re.search(r"chain %s \{\n(.*?)\n  \}" % name, text, re.S).group(1)

    def test_no_established_bypass(self):
        # P0: kurulmuş bağlantılar allow-list kontrolünden önce kabul edilmez
        for text in (self.host, self.netns):
            self.assertNotIn("established", text)
            self.assertNotIn("related", text)
        self.assertIn("ct direction reply ip saddr . tcp sport @allow accept", self.chain(self.netns, "input"))
        self.assertIn("ip saddr . tcp sport != @allow counter drop", self.chain(self.host, "scan_in"))

    def test_scan_out_order(self):
        lines = [l.strip() for l in self.chain(self.host, "scan_out").splitlines()]
        idx = lambda frag: next(i for i, l in enumerate(lines) if frag in l)
        self.assertLess(idx("nfproto != ipv4"), idx("@allow"))
        self.assertLess(idx("ct status dnat"), idx("@allow"))
        # Asla-açılmaz liste hem DNAT sonrası hem DNAT öncesi hedef için, allow-list'ten önce
        for rule in ("ip daddr @never_v4 counter drop", "ct original ip daddr @never_v4 counter drop"):
            self.assertIn(rule, lines)
            self.assertLess(lines.index(rule), idx("ip daddr . tcp dport != @allow"))
        self.assertIn("ip saddr @never_v4 counter drop", [l.strip() for l in self.chain(self.host, "scan_in").splitlines()])
        self.assertIn("ct original ip daddr . ct original proto-dst != @allow", self.chain(self.host, "scan_out"))
        self.assertIn("ip saddr != 10.250.12.2", self.chain(self.host, "scan_out"))
        self.assertTrue(all(l.endswith("drop") or "drop comment" in l for l in lines))

    def test_host_table_is_deny_only_and_scoped(self):
        self.assertNotIn("policy drop", self.host)
        self.assertNotIn("flush ruleset", self.host)
        self.assertNotIn(" accept\n", self.host.replace("policy accept;", ""))
        for line in self.chain(self.host, "forward").splitlines()[1:]:
            self.assertRegex(line, r"(iifname|oifname) \"qa-(scan|backend)0\"")
        self.assertIn('iifname { "qa-scan0", "qa-backend0" } counter drop', self.chain(self.host, "input"))
        for net in ("127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "224.0.0.0/4", "192.168.77.0/28"):
            self.assertIn(net, self.host)

    def test_netns_table_default_drop(self):
        for name in ("output", "input", "forward"):
            self.assertIn("policy drop;", self.chain(self.netns, name))
        committed = (REPO / "deploy/probe-netns/qa_netns.nft").read_text()
        self.assertTrue(committed.endswith(ep.render_create(self.netns, "inet qa_netns")))
        self.assertNotIn("flush ruleset", committed)

    def test_elements(self):
        text = ep.render_elements("inet quantumagility", [(ipaddress.IPv4Address("9.9.9.9"), 443, 180)])
        self.assertEqual(text, "add element inet quantumagility allow { 9.9.9.9 . 443 timeout 180s }\n")
        self.assertEqual(ep.render_elements("inet qa_netns", [("9.9.9.9", 443, 1)], delete=True),
                         "delete element inet qa_netns allow { 9.9.9.9 . 443 }\n")
        for bad in ([("9.9.9.9; flush ruleset", 443, 10)], [("9.9.9.9", True, 10)], [("9.9.9.9", 443, 181)],
                    [("9.9.9.9", 443, 0)], [("9.9.9.9", 443, 10)] * 257):
            with self.subTest(bad=str(bad)[:40]), self.assertRaises((EgressError, ValueError)):
                ep.render_elements("inet quantumagility", bad)


class FakeRunner:
    """nft/ip/docker/nsenter/conntrack'i bellekte simüle eder; çağrılar kaydedilir."""

    def __init__(self, policy):
        self.policy = policy
        self.calls = []
        self.tables = {}          # (layer, table) -> {"text": str, "elements": {(ip, port): timeout}}
        self.fail = set()
        self.probe_net_running = True
        self.scan_members = 1
        self.extra_docker = []

    class P:
        def __init__(self, rc=0, out=""):
            self.returncode, self.stdout, self.stderr = rc, out, ""

    def __call__(self, args, input_text=None, check=True):
        assert isinstance(args, list) and all(isinstance(a, str) for a in args), args
        self.calls.append((list(args), input_text))
        layer = "host"
        if args[:1] == ["nsenter"]:
            assert args[1:3] == ["--target", "4242"] and args[3:5] == ["--net", "--"], args
            layer, args = "netns", args[5:]
        result = self.dispatch(layer, args, input_text)
        if check and result.returncode != 0:
            raise RuntimeError(f"{args[0]} failed")
        return result

    def dispatch(self, layer, args, text):
        if args[0] == "nft":
            if f"nft-{layer}" in self.fail:
                return self.P(1)
            if args[1:] == ["-f", "-"]:
                self.apply(layer, text)
                return self.P()
            if args[1:4] == ["-j", "list", "set"]:
                key = (layer, args[5])
                if key not in self.tables or f"list-{layer}" in self.fail:
                    return self.P(1)
                elem = [{"elem": {"val": {"concat": [ip, port]}, "timeout": t, "expires": t}} for (ip, port), t in self.tables[key]["elements"].items()]
                return self.P(0, json.dumps({"nftables": [{"metainfo": {}}, {"set": {"name": "allow", "elem": elem}}]}))
            if args[1] == "-j" and args[2] == "list":
                key = (layer, args[5])
                if key not in self.tables:
                    return self.P(1)
                body = [{"metainfo": {"version": "1.1.3"}}, {"table": {"name": args[5], "handle": 7}},
                        {"chain": {"name": "c", "text": self.tables[key]["text"], "handle": 9}},
                        {"rule": {"chain": "c", "expr": [{"counter": {"packets": len(self.calls), "bytes": 1}}], "handle": 11}}]
                return self.P(0, json.dumps({"nftables": body}))
            if args[1] == "flush" and args[2] == "set":
                key = (layer, args[4])
                if key in self.tables:
                    self.tables[key]["elements"].clear()
                return self.P()
        if args[0] == "conntrack":
            return self.P(0 if "-L" in args else 1)
        if args[:3] == ["ip", "-j", "addr"]:
            return self.P(0, json.dumps([{"ifname": "uplink0", "addr_info": [{"family": "inet", "local": "192.168.77.20", "prefixlen": 24}]},
                                         {"ifname": "docker0", "addr_info": [{"family": "inet", "local": "172.17.0.1", "prefixlen": 16}]}]))
        if args[:4] == ["ip", "-j", "-4", "addr"]:
            return self.P(0, json.dumps([{"ifname": "eth0", "addr_info": [{"family": "inet", "local": str(self.policy.probe_ip), "prefixlen": 28}]}]))
        if args[:5] == ["ip", "-j", "-4", "route", "show"]:
            return self.P(0, json.dumps([{"dst": "default", "gateway": "192.168.77.1", "dev": "uplink0"}]))
        if args[:5] == ["ip", "-j", "-4", "route", "get"]:
            kind, dev = routes(args[5])
            row = {"dst": args[5], "dev": dev}
            if kind != "unicast":
                row["type"] = kind
            return self.P(0, json.dumps([row]))
        if args[:3] == ["docker", "network", "ls"]:
            return self.P(0, "n1\nn2\n")
        if args[:3] == ["docker", "network", "inspect"]:
            nets = [{"IPAM": {"Config": [{"Subnet": "172.17.0.0/16"}]}, "Options": {}},
                    {"IPAM": {"Config": [{"Subnet": "10.250.12.0/28"}]}, "Options": {"com.docker.network.bridge.name": "qa-scan0"},
                     "Containers": {str(i): {} for i in range(self.scan_members)}}]
            nets += [{"IPAM": {"Config": [{"Subnet": s}]}, "Options": {}} for s in self.extra_docker]
            return self.P(0, json.dumps(nets))
        if args[:3] == ["docker", "ps", "-q"]:
            return self.P(0, "cid\n" if self.probe_net_running else "")
        if args[:2] == ["docker", "inspect"]:
            return self.P(0, json.dumps([{"State": {"Running": True, "Pid": 4242}}]))
        raise AssertionError(f"unexpected command {args}")

    def apply(self, layer, text):
        for m in re.finditer(r"^delete table inet (\S+)$", text, re.M):
            self.tables.pop((layer, m.group(1)), None)
        for m in re.finditer(r"^table inet (\S+) \{\n(.*?)^\}$", text, re.M | re.S):
            self.tables[(layer, m.group(1))] = {"text": m.group(2), "elements": {}}
        for m in re.finditer(r"^(add|delete) element inet (\S+) allow \{ (.*) \}$", text, re.M):
            key = (layer, m.group(2))
            if m.group(1) == "delete" and f"delete-{layer}" in self.fail:
                raise RuntimeError("delete failed")
            if key not in self.tables:
                raise RuntimeError("no such table")
            for part in m.group(3).split(", "):
                bits = part.split()
                pair = (bits[0], int(bits[2]))
                if m.group(1) == "add":
                    self.tables[key]["elements"][pair] = int(bits[4].rstrip("s"))
                else:
                    self.tables[key]["elements"].pop(pair, None)

    def elements(self, layer, table):
        return self.tables.get((layer, table), {}).get("elements", {})


class HelperBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.chmod(self.tmp.name, 0o755)
        root = self.tmp.name
        for d, mode in (("etc/quantumagility", 0o755), ("var/lib/quantumagility/egress/requests", 0o700),
                        ("var/lib/quantumagility/egress/acks", 0o755), ("var/lib/quantumagility/egress-status", 0o755),
                        ("var/lib/qa-egress", 0o700), ("run", 0o755)):
            os.makedirs(os.path.join(root, d), exist_ok=True)
        for d, mode in (("etc", 0o755), ("etc/quantumagility", 0o755), ("var", 0o755), ("var/lib", 0o755),
                        ("var/lib/quantumagility", 0o755), ("var/lib/quantumagility/egress", 0o755),
                        ("var/lib/quantumagility/egress/requests", 0o700), ("var/lib/quantumagility/egress/acks", 0o755),
                        ("var/lib/quantumagility/egress-status", 0o755), ("var/lib/qa-egress", 0o700), ("run", 0o755)):
            os.chmod(os.path.join(root, d), mode)
        uid = os.getuid()
        self.c = qh.Config(root=root, root_uid=uid, worker_uid=uid)
        self.policy = EgressPolicy(copy.deepcopy(POLICY))
        self.write(self.c.policy, POLICY)
        self.now = int(time.time())
        self.runner = FakeRunner(self.policy)
        self.helper = qh.Helper(self.c, self.runner, now=lambda: self.now)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, path, doc, mode=0o644, raw=None):
        with open(path, "wb") as f:
            f.write(raw if raw is not None else json.dumps(doc).encode())
        os.chmod(path, mode)

    def approve(self, ip="9.9.9.9", port=443, ttl=86400, aid="a-1"):
        doc = {"schema": ep.APPROVALS_SCHEMA, "approvals": [{"id": aid, "ip": ip, "port": port, "not_before": self.now - 10,
                                                             "not_after": self.now + ttl, "approver": "ops", "reference": "chg-1"}]}
        self.write(self.c.approvals, doc)

    def request(self, job_id=101, ip="9.9.9.9", port=443, kind="grant", age=0, nonce=None, **override):
        nonce = nonce or secrets.token_hex(16)
        doc = {"schema": ep.REQUEST_SCHEMA, "kind": kind, "job_id": job_id, "ip": ip, "port": port,
               "requested_at": self.now - age, "nonce": nonce, **override}
        self.write(os.path.join(self.c.requests, f"{job_id}-{kind}.json"), doc, 0o600)
        return nonce

    def ack(self, job_id=101, kind="grant"):
        with open(os.path.join(self.c.acks, f"{job_id}-{kind}.json")) as f:
            return json.load(f)


class HelperTests(HelperBase):
    def test_first_sync_installs_both_layers(self):
        self.assertTrue(self.helper.sync())
        self.assertIn(("host", "quantumagility"), self.runner.tables)
        self.assertIn(("netns", "qa_netns"), self.runner.tables)
        status = json.load(open(os.path.join(self.c.status, "status.json")))
        self.assertTrue(status["host_table"] and status["netns_table"])
        # İkinci turda değişiklik yok: tablolar yeniden kurulmaz
        installs = sum(1 for a, t in self.runner.calls if t and "delete table" in t)
        self.helper.sync()
        self.assertEqual(sum(1 for a, t in self.runner.calls if t and "delete table" in t), installs)

    def test_grant_requires_approval_and_is_job_scoped(self):
        self.helper.sync()
        self.approve(ttl=60)
        nonce = self.request()
        self.helper.sync()
        ack = self.ack()
        self.assertEqual((ack["status"], ack["nonce"], ack["ip"], ack["port"]), ("granted", nonce, "9.9.9.9", 443))
        for layer, table in (("host", "quantumagility"), ("netns", "qa_netns")):
            # Süre: min(job TTL, onayın kalan süresi)
            self.assertEqual(self.runner.elements(layer, table), {("9.9.9.9", 443): 60})
        self.assertFalse(os.listdir(self.c.requests))

    def test_worker_request_alone_opens_nothing(self):
        # T22: ele geçirilmiş worker onaylanmamış hedef ister
        self.helper.sync()
        self.approve(ip="9.9.9.9", port=443)
        self.request(job_id=1, ip="1.1.1.1", port=443)
        self.request(job_id=2, ip="9.9.9.9", port=22)
        self.helper.sync()
        self.assertEqual(self.ack(1)["code"], "not_approved")
        self.assertEqual(self.ack(2)["code"], "not_approved")
        self.assertEqual(self.runner.elements("host", "quantumagility"), {})
        self.assertEqual(self.runner.elements("netns", "qa_netns"), {})

    def test_approved_but_unsafe_now_is_denied(self):
        # Onay sonrası host durumu değişti (yeni Docker ağı hedefi kapsıyor) → izin verilmez
        self.helper.sync()
        self.approve(ip="192.168.77.50", port=22)
        self.runner.extra_docker = ["192.168.77.48/28"]
        self.request(ip="192.168.77.50", port=22)
        self.helper.sync()
        self.assertEqual(self.ack()["code"], "docker_subnet")
        self.assertEqual(self.runner.elements("host", "quantumagility"), {})

    def test_stale_future_and_replayed_requests(self):
        self.helper.sync()
        self.approve()
        self.request(job_id=1, age=qh.REQUEST_MAX_AGE + 1)
        self.request(job_id=2, age=-(qh.REQUEST_MAX_SKEW + 1))
        self.helper.sync()
        self.assertEqual(self.ack(1)["code"], "stale_request")
        self.assertEqual(self.ack(2)["code"], "stale_request")
        self.request(job_id=3)
        self.helper.sync()
        self.assertEqual(self.ack(3)["status"], "granted")
        # T21: aynı job ID için ikinci istek — helper yeniden başlasa bile reddedilir
        restarted = qh.Helper(self.c, self.runner, now=lambda: self.now)
        self.request(job_id=3)
        restarted.sync()
        self.assertEqual(self.ack(3)["code"], "replayed_request")

    def test_malformed_requests_fail_closed(self):
        # T20: bozuk export
        self.helper.sync()
        self.approve()
        bad = {"dup.json": None, "7-grant.json": b'{"schema":"x","schema":"y"}', "8-grant.json": b"\xff",
               "9-grant.json": b"x" * (ep.MAX_REQUEST_BYTES + 1), "10-grant.json": b"[]"}
        for name, raw in bad.items():
            if raw is not None:
                self.write(os.path.join(self.c.requests, name), None, 0o600, raw=raw)
        self.request(job_id=11, nonce="A" * 32)
        self.request(job_id=12, ip="9.9.9.9 ")
        self.request(job_id=13, extra=1)
        self.write(os.path.join(self.c.requests, "14-grant.json"), {"schema": ep.REQUEST_SCHEMA, "kind": "grant", "job_id": 15,
                   "ip": "9.9.9.9", "port": 443, "requested_at": self.now, "nonce": "a" * 32}, 0o600)
        os.symlink(self.c.policy, os.path.join(self.c.requests, "16-grant.json"))
        self.helper.sync()
        for job in (7, 8, 9, 10, 11, 12, 13, 14, 16):
            with self.subTest(job=job):
                self.assertEqual(self.ack(job)["status"], "denied")
        self.assertEqual(self.runner.elements("host", "quantumagility"), {})
        self.assertFalse(os.listdir(self.c.requests))

    def test_second_layer_failure_rolls_back(self):
        self.helper.sync()
        self.approve()
        self.runner.fail.add("nft-host")
        self.request()
        self.helper.sync()
        self.assertEqual(self.ack()["code"], "enforcement_unavailable")
        self.runner.fail.clear()
        self.helper.sync()
        # Host katmanı sağlam ama netns ekleme başarılı, host ekleme başarısız → geri alınır
        orig = self.runner.dispatch
        def failing(layer, args, text):
            if layer == "host" and text and text.startswith("add element"):
                return FakeRunner.P(1)
            return orig(layer, args, text)
        self.runner.dispatch = failing
        self.request(job_id=102)
        self.helper.sync()
        self.assertEqual(self.ack(102)["code"], "apply_failed")
        self.assertEqual(self.runner.elements("netns", "qa_netns"), {})
        self.assertNotIn(102, self.helper.load_grants())

    def test_revoke_removes_flow_without_global_flush(self):
        # T18 mantığı: iptal → iki katmandan element silinir, yalnızca ilgili akış için conntrack
        self.helper.sync()
        self.approve(aid="a-9")
        self.request()
        self.helper.sync()
        self.helper.revoke("a-9")
        self.assertEqual(self.runner.elements("host", "quantumagility"), {})
        self.assertEqual(self.runner.elements("netns", "qa_netns"), {})
        conntrack = [a for a, _ in self.runner.calls if "conntrack" in a]
        self.assertTrue(conntrack)
        self.assertTrue(any("-D" in a for a in conntrack))
        self.assertTrue(any("-L" in a for a in conntrack))
        for args in conntrack:
            self.assertEqual(args[args.index("-s") + 1], str(self.runner.policy.probe_ip))
            self.assertEqual(args[args.index("-d") + 1], "9.9.9.9")
            self.assertEqual(args[args.index("--dport") + 1], "443")
            self.assertNotIn("-F", args)
        self.assertEqual(self.helper.load_grants(), {})

    def test_expired_approval_removed_on_sync(self):
        self.helper.sync()
        self.approve(ttl=30)
        self.request()
        self.helper.sync()
        self.now += 31
        self.helper.sync()
        self.assertEqual(self.runner.elements("host", "quantumagility"), {})
        self.assertEqual(self.helper.load_grants(), {})

    def test_lost_or_modified_tables_are_reinstalled_with_active_grants(self):
        # T19 mantığı: tablo silindi/değiştirildi → bir sonraki turda atomik olarak yeniden kurulur
        self.helper.sync()
        self.approve()
        self.request()
        self.helper.sync()
        self.now += 20
        del self.runner.tables[("host", "quantumagility")]
        self.runner.tables[("netns", "qa_netns")]["text"] = "tampered"
        self.assertTrue(self.helper.sync())
        self.assertEqual(self.runner.elements("host", "quantumagility"), {("9.9.9.9", 443): 160})
        self.assertEqual(self.runner.elements("netns", "qa_netns"), {("9.9.9.9", 443): 160})

    def test_netns_unavailable_rejects_requests(self):
        self.helper.sync()
        self.approve()
        self.runner.probe_net_running = False
        self.request()
        self.assertFalse(self.helper.sync())
        self.assertEqual(self.ack()["code"], "enforcement_unavailable")
        self.assertFalse(json.load(open(os.path.join(self.c.status, "status.json")))["netns_table"])

    def test_scan_bridge_must_be_exclusive(self):
        self.helper.sync()
        self.approve()
        self.runner.scan_members = 2
        self.request()
        self.helper.sync()
        self.assertEqual(self.ack()["code"], "scan_bridge_not_exclusive")

    def test_untrusted_policy_closes_everything(self):
        self.helper.sync()
        self.approve()
        self.request()
        self.helper.sync()
        os.chmod(self.c.policy, 0o666)
        with self.assertRaises(PermissionError):
            self.helper.sync()
        self.assertEqual(self.runner.elements("host", "quantumagility"), {})
        self.assertEqual(self.runner.elements("netns", "qa_netns"), {})

    def test_release_denies_unverified_conntrack_cleanup(self):
        self.helper.sync()
        self.approve()
        self.request()
        self.helper.sync()
        nonce = self.ack()["nonce"]
        original = self.runner.__class__.__call__
        def fail_list(runner, args, *a, **kw):
            if "conntrack" in args and "-L" in args:
                return runner.P(1)
            return original(runner, args, *a, **kw)
        from unittest.mock import patch
        self.request(kind="release", nonce=nonce)
        self.request(job_id=102)
        with patch.object(self.runner.__class__, "__call__", fail_list):
            self.assertFalse(self.helper.sync())
            self.assertEqual(self.ack(102)["code"], "cleanup_unverified")
            self.assertEqual(self.helper.load_cleanup(), {("9.9.9.9", 443)})
            with open(os.path.join(self.c.status, "status.json")) as f:
                status = json.load(f)
            self.assertFalse(status["host_table"] or status["netns_table"])
        self.assertEqual(self.ack(kind="release")["code"], "cleanup_unverified")
        self.assertEqual(self.helper.load_grants(), {})

    def test_release_crash_after_persist_never_restores_grant(self):
        from unittest.mock import patch
        self.helper.sync()
        self.approve()
        nonce = self.request()
        self.helper.sync()
        self.request(kind="release", nonce=nonce)
        with patch.object(self.helper, "remove_elements", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.helper.sync()
        self.assertEqual(self.helper.load_grants(), {})
        restarted = qh.Helper(self.c, self.runner, now=lambda: self.now)
        self.assertEqual(restarted.load_cleanup(), {("9.9.9.9", 443)})
        self.assertTrue(restarted.sync())
        self.assertEqual(restarted.load_cleanup(), set())
        calls = [a for a, _ in self.runner.calls if "conntrack" in a and "-L" in a]
        self.assertTrue(calls)
        self.assertTrue(all(a[a.index("-s")+1] == str(self.runner.policy.probe_ip) for a in calls))
        self.assertEqual(self.runner.elements("host", "quantumagility"), {})
        self.assertEqual(self.runner.elements("netns", "qa_netns"), {})

    def test_release_closes_element_early(self):
        self.helper.sync()
        self.approve()
        nonce = self.request()
        self.helper.sync()
        self.request(kind="release", nonce="b" * 32)
        self.helper.sync()
        self.assertEqual(self.ack(kind="release")["code"], "unknown_grant")
        self.request(kind="release", nonce=nonce)
        self.helper.sync()
        self.assertEqual(self.ack(kind="release")["status"], "released")
        self.assertEqual(self.runner.elements("host", "quantumagility"), {})

    def test_lock_is_exclusive(self):
        with self.helper.locked():
            fd = os.open(self.c.lock, os.O_RDWR)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd)

    def test_commands_never_use_a_shell(self):
        self.helper.sync()
        self.approve()
        self.request()
        self.helper.sync()
        for args, text in self.runner.calls:
            self.assertNotIn(args[0], ("sh", "bash", "/bin/sh"))
            if args[-3:] == ["nft", "-f", "-"]:
                self.assertIsInstance(text, str)


class PartialFailureTests(HelperBase):
    """Bir katmandaki hata diğer katmanda kalıcı veya beklenmeyen izin bırakmamalı."""

    def grant_once(self, job_id=101):
        self.request(job_id=job_id)
        self.helper.sync()

    def test_failed_rollback_leftover_is_removed_next_pass(self):
        self.helper.sync(); self.approve()
        orig = self.runner.dispatch
        def failing(layer, args, text):
            if layer == "host" and text and text.startswith("add element"):
                return FakeRunner.P(1)
            return orig(layer, args, text)
        self.runner.dispatch = failing
        self.runner.fail.add("delete-netns")            # geri alma da başarısız
        self.grant_once()
        self.assertEqual(self.ack()["code"], "apply_failed")
        self.assertEqual(self.runner.elements("netns", "qa_netns"), {("9.9.9.9", 443): 180})   # artık kaldı
        self.runner.dispatch = orig
        # Silme hâlâ başarısız: yeni istekler reddedilir, artık element yeni izinle birleşmez
        self.request(job_id=102)
        self.assertFalse(self.helper.sync())
        self.assertEqual(self.ack(102)["code"], "enforcement_unavailable")
        self.runner.fail.discard("delete-netns")
        self.helper.sync()
        self.assertEqual(self.runner.elements("netns", "qa_netns"), {})
        self.assertEqual(self.runner.elements("host", "quantumagility"), {})

    def test_crash_between_add_and_state_save(self):
        # Write-ahead: izin kaydı diske yazılamazsa hiçbir element kernel'e girmez (lab T20: SIGKILL)
        self.helper.sync(); self.approve()
        with patch.object(qh.Helper, "save_grants", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.grant_once()
        self.assertEqual(self.runner.elements("host", "quantumagility"), {})
        self.assertEqual(self.runner.elements("netns", "qa_netns"), {})
        self.helper.sync()
        self.assertEqual(self.runner.elements("host", "quantumagility"), {})
        self.assertEqual(self.runner.elements("netns", "qa_netns"), {})

    def test_grant_is_persisted_before_any_element_is_added(self):
        """Lab T20: helper element ekledikten sonra, kaydetmeden önce öldürülürse kayıtsız erişim kalıyordu.
        Her `add element` anında çift, diskteki grants.json'da zaten bulunmalı."""
        self.helper.sync(); self.approve()
        orig, seen = self.runner.dispatch, []

        def checking(layer, args, text):
            if text and text.startswith("add element"):
                with open(os.path.join(self.c.state, "grants.json")) as f:
                    saved = {(g["ip"], g["port"]) for g in json.load(f).values()}
                seen.append((layer, ("9.9.9.9", 443) in saved))
            return orig(layer, args, text)
        self.runner.dispatch = checking
        self.grant_once()
        self.assertEqual(self.ack()["status"], "granted")
        self.assertEqual(sorted(seen), [("host", True), ("netns", True)])

    def crash_after_write_ahead(self):
        """Write-ahead kaydı diske yazıldıktan sonra, kernel değişikliğinden önce süreç ölür (SIGKILL benzetimi)."""
        self.helper.sync(); self.approve()
        orig = self.runner.dispatch

        class Killed(BaseException):
            pass

        def dying(layer, args, text):
            if text and text.startswith("add element"):
                raise Killed()
            return orig(layer, args, text)
        self.runner.dispatch = dying
        self.request(job_id=101)
        with self.assertRaises(Killed):
            self.helper.sync()
        self.runner.dispatch = orig
        with open(os.path.join(self.c.state, "grants.json")) as f:
            saved = json.load(f)
        self.assertEqual(saved["101"]["applied"], False)
        return saved

    def test_unapplied_grant_is_not_revived_by_a_table_reinstall(self):
        """Edge case 1 (Commit 2): çökmüş, ack'i yazılmamış bir izin, tablo yeniden kurulurken kernel'e eklenmemeli."""
        self.crash_after_write_ahead()
        self.runner.tables.pop(("host", "quantumagility"))          # tablo kayboldu → sync yeniden kurar
        self.helper.sync()
        self.assertEqual(self.runner.elements("host", "quantumagility"), {})
        self.assertEqual(self.runner.elements("netns", "qa_netns"), {})
        with open(os.path.join(self.c.state, "grants.json")) as f:
            self.assertEqual(json.load(f), {}, "crashed grant record is discarded")

    def test_unapplied_grant_is_not_revived_by_init(self):
        self.crash_after_write_ahead()
        self.runner.tables.pop(("host", "quantumagility"))
        self.helper.init()
        self.assertEqual(self.runner.elements("host", "quantumagility"), {})

    def test_applied_grant_is_reinstalled_with_remaining_ttl(self):
        self.helper.sync(); self.approve()
        self.request(job_id=101); self.helper.sync()
        self.assertEqual(self.ack()["status"], "granted")
        with open(os.path.join(self.c.state, "grants.json")) as f:
            self.assertIs(json.load(f)["101"]["applied"], True)
        self.runner.tables.pop(("host", "quantumagility"))
        self.helper.sync()
        self.assertEqual(set(self.runner.elements("host", "quantumagility")), {("9.9.9.9", 443)})

    def test_failed_apply_removes_write_ahead_record(self):
        self.helper.sync(); self.approve()
        orig = self.runner.dispatch
        self.runner.dispatch = lambda layer, args, text: FakeRunner.P(1) if layer == "netns" and text and \
            text.startswith("add element") else orig(layer, args, text)
        self.grant_once()
        self.assertEqual(self.ack()["code"], "apply_failed")
        with open(os.path.join(self.c.state, "grants.json")) as f:
            self.assertEqual(json.load(f), {})

    def test_manually_added_elements_are_removed(self):
        self.helper.sync()
        self.runner.tables[("host", "quantumagility")]["elements"][("1.1.1.1", 443)] = 180
        self.runner.tables[("netns", "qa_netns")]["elements"][("1.1.1.1", 443)] = 180
        self.helper.sync()
        self.assertEqual(self.runner.elements("host", "quantumagility"), {})
        self.assertEqual(self.runner.elements("netns", "qa_netns"), {})

    def test_unreadable_set_blocks_new_grants(self):
        self.helper.sync(); self.approve()
        self.runner.fail.add("list-host")
        self.grant_once()
        self.assertEqual(self.ack()["code"], "enforcement_unavailable")
        self.assertEqual(self.runner.elements("netns", "qa_netns"), {})

    def test_revocation_with_one_layer_failing_converges(self):
        self.helper.sync(); self.approve(aid="a-7")
        self.grant_once()
        self.runner.fail.add("delete-host")
        with self.assertRaisesRegex(ep.EgressError, "cleanup_unverified"):
            self.helper.revoke("a-7")
        self.assertEqual(self.helper.load_cleanup(), {("9.9.9.9", 443)})
        self.assertEqual(self.runner.elements("netns", "qa_netns"), {})
        self.assertEqual(self.runner.elements("host", "quantumagility"), {("9.9.9.9", 443): 180})
        self.runner.fail.discard("delete-host")
        self.assertTrue(self.helper.sync())
        self.assertEqual(self.helper.load_cleanup(), set())
        self.assertEqual(self.runner.elements("host", "quantumagility"), {})

    def test_tampered_approvals_close_everything(self):
        # Güven sınırı: onay dosyası root dışında yazılabilir hale gelirse mevcut izinler de kapanır
        self.helper.sync(); self.approve()
        self.grant_once()
        os.chmod(self.c.approvals, 0o664)
        with self.assertRaises(PermissionError):
            self.helper.sync()
        self.assertEqual(self.runner.elements("host", "quantumagility"), {})
        self.assertEqual(self.runner.elements("netns", "qa_netns"), {})
        self.assertEqual(self.helper.load_grants(), {})

    def test_approvals_directory_writable_by_others_is_untrusted(self):
        self.helper.sync(); self.approve()
        os.chmod(os.path.dirname(self.c.approvals), 0o777)
        try:
            with self.assertRaises(PermissionError):
                self.helper.sync()
        finally:
            os.chmod(os.path.dirname(self.c.approvals), 0o755)


class TrustedPathTests(unittest.TestCase):
    def test_untrusted_components(self):
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d, 0o755)
            f = os.path.join(d, "p.json")
            Path(f).write_text("{}")
            os.chmod(f, 0o644)
            qh.require_trusted(f, os.getuid(), stop_at=d)
            for mode in (0o664, 0o646):
                os.chmod(f, mode)
                with self.subTest(mode=oct(mode)), self.assertRaises(PermissionError):
                    qh.require_trusted(f, os.getuid(), stop_at=d)
            os.chmod(f, 0o644)
            with self.assertRaises(PermissionError):
                qh.require_trusted(f, os.getuid() + 1, stop_at=d)
            link = os.path.join(d, "l.json")
            os.symlink(f, link)
            with self.assertRaises(PermissionError):
                qh.require_trusted(link, os.getuid(), stop_at=d)


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.req = os.path.join(self.tmp.name, "requests")
        self.acks = os.path.join(self.tmp.name, "acks")
        os.mkdir(self.req, 0o700); os.chmod(self.req, 0o700)
        os.mkdir(self.acks, 0o755)

    def tearDown(self):
        self.tmp.cleanup()

    def clear_acks(self):
        for name in os.listdir(self.acks):
            os.unlink(os.path.join(self.acks, name))

    def respond(self, **fields):
        """Bir sonraki request'e helper gibi yanıt veren sahte uyku fonksiyonu."""
        def sleep(_):
            for name in os.listdir(self.req):
                if name.startswith("."):
                    continue
                doc = json.loads(Path(self.req, name).read_text())
                ack = {"schema": egress_client.ACK_SCHEMA, "job_id": doc["job_id"], "kind": doc["kind"], "nonce": doc["nonce"],
                       "status": "granted", "code": "", "ip": doc["ip"], "port": doc["port"], "expires_at": int(time.time()) + 100}
                ack.update(fields)
                p = Path(self.acks, name)
                p.write_text(json.dumps(ack))
                os.chmod(p, 0o644)
                os.unlink(Path(self.req, name))
        return sleep

    def call(self, sleep, timeout=1):
        return egress_client.request_grant(5, "9.9.9.9", 443, request_dir=self.req, ack_dir=self.acks, timeout=timeout,
                                           root_uid=os.getuid(), sleep=sleep)

    def test_request_file_and_grant(self):
        seen = {}
        respond = self.respond()
        def sleep(x):
            name = [n for n in os.listdir(self.req) if not n.startswith(".")][0]
            seen["mode"] = os.stat(Path(self.req, name)).st_mode & 0o777
            seen["doc"] = json.loads(Path(self.req, name).read_text())
            respond(x)
        nonce, expires = self.call(sleep)
        self.assertEqual(seen["mode"], 0o600)
        self.assertEqual(set(seen["doc"]), {"schema", "kind", "job_id", "ip", "port", "requested_at", "nonce"})
        self.assertEqual(seen["doc"]["nonce"], nonce)

    def test_denied_mismatched_forged_and_missing_acks(self):
        cases = {"denied": ({"status": "denied", "code": "not_approved"}, "not_approved"),
                 "ip mismatch": ({"ip": "1.1.1.1"}, "ack_mismatch"), "expired": ({"expires_at": 1}, "ack_mismatch"),
                 "extra field": ({"extra": 1}, "malformed_ack")}
        for name, (fields, code) in cases.items():
            self.clear_acks()
            with self.subTest(case=name), self.assertRaises(egress_client.EgressDenied) as ctx:
                self.call(self.respond(**fields))
            self.assertEqual(ctx.exception.code, code)
        self.clear_acks()
        with self.assertRaises(egress_client.EgressDenied) as ctx:
            self.call(self.respond(nonce="0" * 32), timeout=0.5)   # eski/yabancı nonce yok sayılır
        self.assertEqual(ctx.exception.code, "ack_timeout")
        with self.assertRaises(egress_client.EgressDenied) as ctx:
            egress_client.request_grant(6, "9.9.9.9", 443, request_dir=self.req, ack_dir=self.acks, timeout=0.5,
                                        root_uid=os.getuid() + 1, sleep=self.respond())
        self.assertEqual(ctx.exception.code, "untrusted_ack")

    def test_request_dir_must_be_private(self):
        os.chmod(self.req, 0o755)
        with self.assertRaises(PermissionError):
            self.call(self.respond())


class KernelGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.marker = os.path.join(self.tmp.name, "ready")
        self.status = os.path.join(self.tmp.name, "status.json")
        self.env = patch.dict(os.environ, {"QA_PROBE_KERNEL_GATE": "required"})
        self.env.start()
        self.put(self.marker, {"schema": "qa-netns-ready-1", "netns": os.readlink("/proc/self/ns/net"), "table": "qa_netns"})
        self.put(self.status, {"schema": "qa-egress-status-1", "checked_at": int(time.time()), "host_table": True,
                               "netns_table": True, "ruleset_sha256": "0" * 64})

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def put(self, path, doc, mode=0o644):
        Path(path).write_text(json.dumps(doc))
        os.chmod(path, mode)

    def gate(self, **kw):
        probe_service.kernel_gate(marker=self.marker, status=self.status, owner=os.getuid(), **kw)

    def assertRejected(self, **kw):
        with self.assertRaises(probe_service.RequestRejected) as ctx:
            self.gate(**kw)
        self.assertEqual(ctx.exception.code, "kernel_gate")

    def test_passes_only_when_both_layers_reported(self):
        self.gate()

    def test_failures(self):
        self.put(self.marker, {"schema": "qa-netns-ready-1", "netns": "net:[1]", "table": "qa_netns"})
        self.assertRejected()                                     # eski namespace'in işareti
        self.put(self.marker, {"schema": "qa-netns-ready-1", "netns": os.readlink("/proc/self/ns/net"), "table": "qa_netns"})
        self.assertRejected(now=time.time() + probe_service.STATUS_MAX_AGE + 5)   # helper durumu bayat
        for field in ("host_table", "netns_table"):
            doc = json.loads(Path(self.status).read_text()); good = dict(doc)
            doc[field] = False; self.put(self.status, doc)
            with self.subTest(field=field):
                self.assertRejected()
            self.put(self.status, good)
        os.chmod(self.status, 0o666)
        self.assertRejected()                                     # yazılabilir durum dosyası
        os.chmod(self.status, 0o644)
        os.unlink(self.marker)
        self.assertRejected()                                     # işaret yok

    def test_non_object_status(self):
        for value in (None, [], 1, "invalid", True):
            self.put(self.status, value)
            with self.subTest(value=value):
                self.assertRejected()

    def test_mode_values(self):
        with patch.dict(os.environ, {"QA_PROBE_KERNEL_GATE": "off"}):
            self.assertRejected()                                 # bilinmeyen değer: reddet
        with patch.dict(os.environ, {"QA_PROBE_KERNEL_GATE": "fixture-disabled"}):
            os.unlink(self.marker)
            self.gate()


if __name__ == "__main__":
    unittest.main()
