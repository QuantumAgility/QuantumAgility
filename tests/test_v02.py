import unittest
from unittest.mock import patch
import scanner
class Tests(unittest.TestCase):
    @patch("scanner.run")
    def test_group(self,r):
        r.return_value={"exit":0,"output":"CONNECTION ESTABLISHED\nTLSv1.3\nNegotiated TLS1.3 group: X25519MLKEM768"}
        self.assertEqual(scanner.probe([], "X25519MLKEM768")["status"],"verified")
        self.assertEqual(scanner.probe([], "X448MLKEM1024")["status"],"unknown")
    @patch("scanner.run")
    def test_failure(self,r):
        r.return_value={"exit":1,"output":"alert handshake failure"}
        self.assertEqual(scanner.probe([], "X25519MLKEM768")["status"],"handshake_failed")
    @patch("scanner.run")
    def test_ssh(self,r):
        r.return_value={"exit":255,"output":"debug1: kex: algorithm: mlkem768x25519-sha256\nis known and matches\nSSH2_MSG_NEWKEYS received"}
        self.assertEqual(scanner.ssh_scan("localhost",22)["status"],"hybrid_verified")
    @patch("scanner.run")
    def test_unsupported(self,r):
        r.return_value={"exit":1,"output":"group cannot be set"}
        self.assertEqual(scanner.probe([], "X25519MLKEM768")["status"],"scanner_unsupported")
