import os
import unittest
import tempfile
from pathlib import Path
from test_assessment import report
from evidence_bundle import crypto
from quantumagility.dsse import ALGS, sign_cbom, verify_cbom, verify_report, _sign, CBOM_TYPE
from evidence_errors import SchemaError, SignatureInvalid

@unittest.skipUnless(os.environ.get("QA_DSSE_REAL_TEST")=="1","requires OpenSSL 3.5")
class SignedCBOMTests(unittest.TestCase):
    def test_real_signatures(self):
        with tempfile.TemporaryDirectory() as tmp:
            keys,pubs={},{}
            for alg in ALGS:
                keys[alg]=Path(tmp)/alg
                pubs[alg]=Path(tmp)/(alg+".pub")
                crypto(["genpkey","-algorithm",alg,"-out",str(keys[alg])])
                pubs[alg].write_bytes(crypto(["pkey","-in",str(keys[alg]),"-pubout"]))
            envelope=sign_cbom(report("tls"),keys)
            self.assertTrue(verify_cbom(envelope,pubs)["verified"])
            with self.assertRaises(SchemaError):
                verify_report(envelope,pubs)
            with self.assertRaises(SchemaError):
                _sign({"report":report("tls"),"inventory":{}},keys,CBOM_TYPE)
            sig=envelope["signatures"][1]["sig"]
            envelope["signatures"][1]["sig"]=("A" if sig[0]!="A" else "B")+sig[1:]
            with self.assertRaises(SignatureInvalid):
                verify_cbom(envelope,pubs)
