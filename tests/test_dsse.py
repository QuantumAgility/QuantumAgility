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

    @unittest.skipUnless(__import__("os").environ.get("QA_DSSE_REAL_TEST") == "1", "requires pinned OpenSSL 3.5 integration environment")
    def test_real_dual_signatures(self):
        import copy
        import tempfile
        from pathlib import Path
        from evidence_bundle import crypto
        from strict_json import strict_loads
        from quantumagility.dsse import sign_report, ALGS
        from evidence_errors import SignatureInvalid
        report = strict_loads(Path("tests/fixtures/evidence/wire-report-synthetic.json").read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            keys, pubs = {}, {}
            for alg in ALGS:
                keys[alg] = Path(tmp)/alg
                pubs[alg] = Path(tmp)/(alg+".pub")
                crypto(["genpkey","-algorithm",alg,"-out",str(keys[alg])])
                pubs[alg].write_bytes(crypto(["pkey","-in",str(keys[alg]),"-pubout"]))
            envelope = sign_report(report, keys)
            self.assertTrue(verify_report(envelope, pubs)["verified"])
            with self.assertRaises(SchemaError):
                verify_report(envelope, pubs, require_capture=True)
            from quantumagility.dsse import capture_and_sign
            captured = capture_and_sign(lambda: report, keys)
            self.assertTrue(verify_report(captured, pubs, require_capture=True)["capture_claim"])
            bad = copy.deepcopy(envelope)
            sig = bad["signatures"][0]["sig"]
            bad["signatures"][0]["sig"] = ("A" if sig[0] != "A" else "B")+sig[1:]
            with self.assertRaises(SignatureInvalid):
                verify_report(bad, pubs)
            bad = copy.deepcopy(envelope)
            bad["signatures"][1] = bad["signatures"][0]
            with self.assertRaises(SchemaError):
                verify_report(bad, pubs)
