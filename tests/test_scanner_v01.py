import unittest
from unittest.mock import patch
import scanner_v01 as scanner

class ScannerTests(unittest.TestCase):
    @patch("scanner_v01.run")
    def test_ssh_hybrid(self, run):
        run.return_value = {"exit":255,"output":"debug1: kex: algorithm: mlkem768x25519-sha256"}
        self.assertEqual(scanner.ssh_scan("localhost",22)["status"],"hybrid_selected")
    @patch("scanner_v01.run")
    def test_tls_unsupported(self, run):
        run.side_effect = [{"exit":0,"output":"CONNECTION ESTABLISHED TLSv1.3"},{"exit":1,"output":"group cannot be set"}]
        self.assertEqual(scanner.tls_scan("localhost",443)["hybrid_status"],"scanner_unsupported")
    @patch("scanner_v01.run")
    def test_tls_hybrid(self, run):
        run.return_value = {"exit":0,"output":"CONNECTION ESTABLISHED TLSv1.3"}
        self.assertEqual(scanner.tls_scan("localhost",443)["hybrid_status"],"hybrid_handshake_observed")
    @patch("scanner_v01.run")
    def test_tls_unknown(self, run):
        run.return_value = {"exit":1,"output":"connection refused"}
        self.assertEqual(scanner.tls_scan("localhost",443)["hybrid_status"],"unknown")
