import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from quantumagility.core import scan
from quantumagility.cli import main


class StandaloneTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.policy = Path(self.tmp.name) / "policy.json"
        self.policy.write_text(json.dumps({
            "schema": "qa-network-policy-1",
            "protected_networks": [{"network": "10.0.0.0/24", "label": "management"}],
            "private_networks": ["192.168.1.0/24"],
        }))

    @patch("quantumagility.core.tls_scan")
    def test_denials_before_network(self, probe):
        for ip, authorized, private in [
            ("192.168.1.5", False, True), ("192.168.1.5", True, False),
            ("127.0.0.1", True, True), ("169.254.169.254", True, True),
            ("10.0.0.5", True, True), ("example.com", True, True),
            ("::1", True, True),
        ]:
            with self.subTest(ip=ip), self.assertRaises(ValueError):
                scan("tls", ip, 443, policy_path=self.policy,
                     authorized=authorized, allow_private=private)
        probe.assert_not_called()

    @patch("quantumagility.core.tls_scan", return_value={})
    def test_allowed_pinned_target(self, probe):
        report = scan("tls", "192.168.1.5", 443, policy_path=self.policy,
                      authorized=True, allow_private=True, server_name="example.com")
        self.assertEqual(probe.call_args.args, ("192.168.1.5", 443))
        self.assertEqual(report["network_policy"]["kernel_enforcement"], "not_verified")
        self.assertEqual(report["execution_context"], "standalone")

    @patch("quantumagility.core.tls_scan")
    def test_managed_worker_denied(self, probe):
        with patch.dict("os.environ", {"QA_SCANNER_WORKER": "1"}), self.assertRaises(ValueError):
            scan("tls", "192.168.1.5", 443, policy_path=self.policy,
                 authorized=True, allow_private=True)
        probe.assert_not_called()

    def test_cli_version(self):
        self.assertEqual(main(["version"]), 0)

    def test_cli_missing_bundle(self):
        self.assertNotEqual(main(["verify", str(self.policy) + ".missing"]), 0)

    def test_invalid_assessment_document(self):
        p = Path(self.tmp.name) / "bad.json"
        p.write_text("[]")
        self.assertEqual(main(["assess", str(p)]), 2)

    def test_missing_bundle_is_operational_error(self):
        self.assertEqual(main(["verify", str(self.policy) + ".missing"]), 3)
