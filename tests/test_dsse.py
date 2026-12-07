import unittest
from quantumagility.dsse import pae, verify_report
from evidence_errors import SignerError, SchemaError

class DSSETests(unittest.TestCase):
    def test_pae(self):
        self.assertEqual(pae("text/plain", b"hello"), b"DSSEv1 10 text/plain 5 hello")
        self.assertEqual(pae("é", b""), b"DSSEv1 2 \xc3\xa9 0 ")
    def test_missing_key(self):
        with self.assertRaises(SignerError):
            verify_report({}, {})
    def test_wrong_type(self):
        with self.assertRaises(SchemaError):
            verify_report({"payloadType":"other","payload":"","signatures":[]}, {"Ed25519":"x","ML-DSA-65":"y"})
