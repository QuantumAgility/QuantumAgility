import unittest
from test_assessment import report
from quantumagility.cbom import inventory

class CBOMTests(unittest.TestCase):
    def test_tls_dedup(self):
        r = inventory(report("tls"))
        x = [a for a in r["cryptographic_assets"] if a["algorithm"]=="X25519"]
        self.assertEqual(len(x),1)
        self.assertEqual(x[0]["observations"],["negotiated","verified-probe"])
        self.assertFalse(r["identity"]["trust_verified"])
    def test_ssh_offer_not_verified(self):
        source = report("ssh")
        source["result"]["server_offered_kex"] = ["curve25519-sha256"]
        r = inventory(source)
        a = next(a for a in r["cryptographic_assets"] if a["algorithm"]=="curve25519-sha256")
        self.assertEqual(a["observations"],["offered"])
    def test_stable_digest(self):
        source = report("tls")
        self.assertEqual(inventory(source),inventory(source))
        source["target"]="different"
        self.assertNotEqual(inventory(source)["source_sha256"],inventory(report("tls"))["source_sha256"])
