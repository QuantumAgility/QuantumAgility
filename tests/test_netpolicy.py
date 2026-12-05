"""netpolicy: adres sınıflandırması, private izinleri, korunan ağlar ve fail-closed yapılandırma."""
import ipaddress
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from netpolicy import (BUILTIN_PROTECTED, ENV_VAR, NetworkPolicy, NetworkPolicyError, SPECIAL_PURPOSE, TargetDenied,
                       check_target, classify, load_policy, parse_policy, policy_from_env)

ROOT = Path(__file__).resolve().parent.parent
GLOBAL_IP = "9.9.9.9"  # Testler bağlantı kurmaz; yalnızca sınıflandırma


def policy(protected=("172.30.10.0/24",), private=("10.20.0.0/16",)):
    return parse_policy({
        "schema": "qa-network-policy-1",
        "protected_networks": [{"network": n, "label": f"test {n}"} for n in protected],
        "private_networks": list(private),
    })


class ClassificationTests(unittest.TestCase):
    def setUp(self):
        self.policy = policy()

    def denied(self, value, category):
        with self.assertRaises(TargetDenied) as ctx:
            classify(value, self.policy)
        self.assertEqual(ctx.exception.category, category, value)

    def test_global_unicast_allowed(self):
        for ip in (GLOBAL_IP, "1.1.1.1", "8.8.8.8", "100.63.255.255", "100.128.0.0", "223.255.255.254"):
            with self.subTest(ip=ip):
                decision = classify(ip, self.policy)
                self.assertEqual((decision.category, decision.requires_private_approval), ("global", False))

    def test_special_purpose_classes(self):
        cases = {
            "0.0.0.0": "this_network", "0.1.2.3": "this_network",
            "127.0.0.1": "loopback", "127.255.255.254": "loopback",
            "169.254.1.1": "link_local",
            "100.64.0.1": "cgnat_shared", "100.127.255.254": "cgnat_shared",
            "192.0.0.8": "ietf_protocol_assignments",
            "192.0.2.10": "documentation", "198.51.100.1": "documentation", "203.0.113.5": "documentation",
            "198.18.0.1": "benchmarking", "198.19.255.255": "benchmarking",
            "192.88.99.1": "deprecated_6to4_relay",
            "224.0.0.1": "multicast", "239.255.255.250": "multicast",
            "240.0.0.1": "reserved", "254.255.255.255": "reserved",
            "255.255.255.255": "broadcast",
        }
        for ip, category in cases.items():
            with self.subTest(ip=ip):
                self.denied(ip, category)

    def test_builtin_metadata_endpoints_protected(self):
        for ip in ("169.254.169.254", "169.254.170.2", "100.100.100.200", "168.63.129.16"):
            with self.subTest(ip=ip):
                self.denied(ip, "protected")
        # Azure WireServer global bir adres; is_global tek başına onu reddetmezdi
        self.assertTrue(ipaddress.IPv4Address("168.63.129.16").is_global)

    def test_configured_protected_networks(self):
        self.denied("172.30.10.5", "protected")

    def test_private_requires_configured_network(self):
        decision = classify("10.20.1.1", self.policy)
        self.assertEqual((decision.category, decision.requires_private_approval), ("private", True))
        for ip in ("10.21.0.1", "172.16.0.1", "192.168.1.1"):
            with self.subTest(ip=ip):
                self.denied(ip, "private_not_allowed")

    def test_protected_beats_private_allowance(self):
        # Private izinli ağ, korunan bir Docker subnet'i kapsasa bile korunan subnet reddedilir
        p = policy(protected=("10.20.5.0/24",), private=("10.20.0.0/16",))
        with self.assertRaises(TargetDenied) as ctx:
            check_target("10.20.5.7", 443, p, allow_private=True)
        self.assertEqual(ctx.exception.category, "protected")
        self.assertEqual(check_target("10.20.6.7", 443, p, allow_private=True).category, "private")

    def test_ipv6_and_invalid_inputs(self):
        for value, category in (("2001:4860:4860::8888", "ipv6_unsupported"), ("::ffff:9.9.9.9", "ipv6_unsupported"),
                                ("::1", "ipv6_unsupported"), ("example.com", "invalid"), ("", "invalid"),
                                ("9.9.9.9 ", "invalid"), ("09.9.9.9", "invalid"), (None, "invalid"), (167772161, "invalid")):
            with self.subTest(value=value):
                self.denied(value, category)

    def test_every_special_block_edge(self):
        # Her özel bloğun ilk ve son adresi reddedilir; bloğun hemen dışı ise kategorisini değiştirir
        for net, name in SPECIAL_PURPOSE + BUILTIN_PROTECTED:
            for ip in (net.network_address, net.broadcast_address):
                with self.subTest(net=str(net), ip=str(ip)), self.assertRaises(TargetDenied):
                    classify(str(ip), self.policy)

    def test_policy_required(self):
        with self.assertRaises(NetworkPolicyError):
            classify(GLOBAL_IP, None)


class CheckTargetTests(unittest.TestCase):
    def setUp(self):
        self.policy = policy()

    def test_private_needs_explicit_approval(self):
        with self.assertRaises(TargetDenied) as ctx:
            check_target("10.20.1.1", 22, self.policy, allow_private=False)
        self.assertEqual(ctx.exception.category, "private_requires_approval")
        self.assertEqual(check_target("10.20.1.1", 22, self.policy, allow_private=True).category, "private")

    def test_private_approval_does_not_open_other_classes(self):
        for ip in ("100.64.0.1", "224.0.0.1", "127.0.0.1", "169.254.169.254", "172.30.10.5", "192.168.0.1"):
            with self.subTest(ip=ip), self.assertRaises(TargetDenied):
                check_target(ip, 443, self.policy, allow_private=True)

    def test_port_and_flag_types(self):
        for port in (0, 65536, "443", True, None, 443.0):
            with self.subTest(port=port), self.assertRaises(TargetDenied):
                check_target(GLOBAL_IP, port, self.policy, allow_private=False)
        with self.assertRaises(TypeError):
            check_target(GLOBAL_IP, 443, self.policy, allow_private="yes")
        with self.assertRaises(TypeError):
            check_target(GLOBAL_IP, 443, self.policy)


class PolicyConfigTests(unittest.TestCase):
    def write(self, document):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        handle.write(document if isinstance(document, str) else json.dumps(document))
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def test_policy_digest_is_file_sha256(self):
        import hashlib
        path = self.write({"schema": "qa-network-policy-1", "protected_networks": [{"network": "172.30.10.0/24", "label": "b"}]})
        self.assertEqual(load_policy(path).sha256, hashlib.sha256(Path(path).read_bytes()).hexdigest())

    def test_valid_file(self):
        path = self.write({"schema": "qa-network-policy-1", "protected_networks": [{"network": "172.30.10.0/24", "label": "backend"}]})
        loaded = load_policy(path)
        self.assertIsInstance(loaded, NetworkPolicy)
        self.assertEqual(loaded.private_allowed, ())

    def test_example_file_is_valid(self):
        load_policy(ROOT / "deploy" / "network-policy.example.json")

    def test_missing_or_invalid_configuration_fails_closed(self):
        bad = [
            "", "not json", "[]", '{"schema":"qa-network-policy-1"}',
            {"schema": "qa-network-policy-0", "protected_networks": [{"network": "172.30.0.0/24", "label": "x"}]},
            {"schema": "qa-network-policy-1", "protected_networks": []},
            {"schema": "qa-network-policy-1", "protected_networks": ["172.30.0.0/24"]},
            {"schema": "qa-network-policy-1", "protected_networks": [{"network": "172.30.0.1/24", "label": "host bits"}]},
            {"schema": "qa-network-policy-1", "protected_networks": [{"network": "172.30.0.0/24", "label": " "}]},
            {"schema": "qa-network-policy-1", "protected_networks": [{"network": "172.30.0.0/24", "label": "x"}], "private_networks": ["100.64.0.0/10"]},
            {"schema": "qa-network-policy-1", "protected_networks": [{"network": "172.30.0.0/24", "label": "x"}], "private_networks": ["0.0.0.0/0"]},
            {"schema": "qa-network-policy-1", "protected_networks": [{"network": "172.30.0.0/24", "label": "x"}], "extra": 1},
            '{"schema":"qa-network-policy-1","schema":"qa-network-policy-1","protected_networks":[{"network":"172.30.0.0/24","label":"x"}]}',
        ]
        for document in bad:
            with self.subTest(document=str(document)[:60]), self.assertRaises(NetworkPolicyError):
                load_policy(self.write(document))
        with self.assertRaises(NetworkPolicyError):
            load_policy("/nonexistent/network-policy.json")

    def test_env_loading(self):
        with self.assertRaisesRegex(NetworkPolicyError, ENV_VAR):
            policy_from_env({})
        with self.assertRaisesRegex(NetworkPolicyError, ENV_VAR):
            policy_from_env({ENV_VAR: "  "})
        path = self.write({"schema": "qa-network-policy-1", "protected_networks": [{"network": "172.30.10.0/24", "label": "b"}]})
        self.assertEqual(policy_from_env({ENV_VAR: path}).source, path)


class ScannerBoundaryTests(unittest.TestCase):
    """Standalone CLI ile managed worker sınırı."""

    def run_scanner(self, *args, env=None):
        environment = {k: v for k, v in os.environ.items() if k != "QA_SCANNER_WORKER"}
        environment.update(env or {})
        return subprocess.run([sys.executable, str(ROOT / "scanner.py"), *args], capture_output=True, text=True, timeout=30, cwd=ROOT, env=environment)

    def setUp(self):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump({"schema": "qa-network-policy-1", "protected_networks": [{"network": "172.30.10.0/24", "label": "b"}], "private_networks": ["10.20.0.0/16"]}, handle)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        self.policy_path = handle.name
        self.policy_sha = load_policy(handle.name).sha256

    def test_worker_environment_requires_policy(self):
        p = self.run_scanner("tls", "--target", GLOBAL_IP, env={"QA_SCANNER_WORKER": "1"})
        self.assertEqual(p.returncode, 2)
        self.assertIn("requires --network-policy", p.stderr)

    def test_managed_mode_denies_before_connecting(self):
        for target, extra in (("127.0.0.1", []), ("169.254.169.254", []), ("172.30.10.5", ["--allow-private"]),
                              ("10.20.1.1", []), ("100.64.0.1", ["--allow-private"]), ("localhost", [])):
            with self.subTest(target=target):
                p = self.run_scanner("ssh", "--target", target, "--port", "22", "--network-policy", self.policy_path,
                                     "--network-policy-sha256", self.policy_sha, *extra, env={"QA_SCANNER_WORKER": "1"})
                self.assertEqual(p.returncode, 2, p.stdout)
                self.assertIn("denied by network policy", p.stderr)
                self.assertEqual(p.stdout, "")

    def test_worker_requires_policy_digest(self):
        p = self.run_scanner("tls", "--target", GLOBAL_IP, "--network-policy", self.policy_path, env={"QA_SCANNER_WORKER": "1"})
        self.assertEqual(p.returncode, 2)
        self.assertIn("--network-policy-sha256", p.stderr)

    def test_policy_changed_after_check_fails_closed(self):
        p = self.run_scanner("tls", "--target", GLOBAL_IP, "--network-policy", self.policy_path,
                             "--network-policy-sha256", "0" * 64, env={"QA_SCANNER_WORKER": "1"})
        self.assertEqual(p.returncode, 2)
        self.assertIn("policy changed", p.stderr)
        self.assertEqual(p.stdout, "")

    def test_managed_mode_invalid_policy_fails_closed(self):
        p = self.run_scanner("tls", "--target", GLOBAL_IP, "--network-policy", "/nonexistent.json")
        self.assertEqual(p.returncode, 2)
        self.assertIn("denied by network policy", p.stderr)

    def test_allow_private_requires_policy(self):
        p = self.run_scanner("tls", "--target", GLOBAL_IP, "--allow-private")
        self.assertEqual(p.returncode, 2)

    def test_managed_check_reports_context(self):
        from scanner import managed_check
        self.assertEqual(managed_check("10.20.1.1", 22, self.policy_path, True)["address_class"], "private")
        record = managed_check(GLOBAL_IP, 443, self.policy_path, False, self.policy_sha)
        self.assertEqual((record["address_class"], record["sha256"], record["schema"]), ("global", self.policy_sha, "qa-network-policy-1"))
        self.assertEqual((record["enforcement"], record["kernel_enforcement"]), ("application", "not_verified"))


if __name__ == "__main__":
    unittest.main()
