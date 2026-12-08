import unittest
from test_assessment import report
from quantumagility.fleet_cbom import aggregate, compare

class FleetTests(unittest.TestCase):
    def test_aggregate(self):
        a,b=report("tls"),report("tls")
        b["target"]="second"
        r=aggregate([a,b])
        self.assertEqual(r["endpoint_count"],2)
        self.assertTrue(all(x["endpoint_count"]==2 for x in r["algorithms"]))
    def test_duplicate(self):
        with self.assertRaises(ValueError):
            aggregate([report("tls"),report("tls")])
    def test_drift(self):
        r=compare(report("tls"),report("lab"))
        self.assertTrue(any(x["algorithm"]=="X25519MLKEM768" for x in r["added"]))
        self.assertTrue(any(x["algorithm"]=="X25519" for x in r["no_longer_observed"]))
    def test_mismatch(self):
        with self.assertRaises(ValueError):
            compare(report("tls"),report("ssh"))

    def test_virtual_hosts(self):
        a,b=report("tls"),report("tls")
        a["result"]["sni"]={"sent":True,"server_name":"a.example.invalid"}
        b["result"]["sni"]={"sent":True,"server_name":"b.example.invalid"}
        self.assertEqual(aggregate([a,b])["endpoint_count"],2)
        with self.assertRaises(ValueError):
            compare(a,b)
