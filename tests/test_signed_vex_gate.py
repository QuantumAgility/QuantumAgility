import base64
import copy
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from tools.signed_vex_gate import CVES, PACKAGES, VERSION, filter_report, verified_document
from tools.security_gate import check

class SignedVexTests(unittest.TestCase):
    def setUp(self):
        self.image = "sha256:" + "a"*64
        self.doc = {"statements":[{"vulnerability":{"name":c},"status":"fixed","products":[{"@id":f"urn:quantumagility:docker-image-config:{self.image}:runtime","subcomponents":[{"@id":f"pkg:deb/debian/{p}@1%3A10.6p2-1~bpo13%2B1?arch=amd64&distro=debian-13"} for p in PACKAGES]}]} for c in CVES]}
        self.report = {"SchemaVersion":2,"Metadata":{"ImageID":self.image},"Results":[{"Class":"os-pkgs","Vulnerabilities":[{"VulnerabilityID":c,"PkgName":p,"InstalledVersion":VERSION,"Severity":"CRITICAL","PkgIdentifier":{"PURL":f"pkg:deb/debian/{p}@10.6p2-1~bpo13%2B1?arch=amd64&distro=debian-13.8&epoch=1"}} for c in CVES for p in PACKAGES]}]}
    def test_scope(self):
        _, removed = filter_report(copy.deepcopy(self.report),self.doc,self.image,"runtime")
        self.assertEqual(len(removed),12)
        for image, variant in (("wrong","runtime"),(self.image,"probe")):
            with self.assertRaises(ValueError):
                filter_report(copy.deepcopy(self.report),self.doc,image,variant)
    def test_unreviewed_records_retained(self):
        for field in ("InstalledVersion","PURL","VulnerabilityID"):
            with self.subTest(field=field):
                report=copy.deepcopy(self.report)
                v=report["Results"][0]["Vulnerabilities"][0]
                if field=="PURL": v["PkgIdentifier"]["PURL"]="wrong"
                else: v[field]="wrong"
                filtered,removed=filter_report(report,self.doc,self.image,"runtime")
                self.assertEqual(len(removed),11)
                self.assertTrue(check(filtered,{"expires":"2099-01-01","high":[]}))
    def test_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            payload=p/"payload"; payload.write_text(json.dumps(self.doc))
            for name in ("correct","wrong"):
                subprocess.run(["openssl","genpkey","-algorithm","EC","-pkeyopt","ec_paramgen_curve:P-256","-out",str(p/name)],check=True)
                subprocess.run(["openssl","pkey","-in",str(p/name),"-pubout","-out",str(p/(name+".pub"))],check=True)
            sig=subprocess.check_output(["openssl","dgst","-sha256","-sign",str(p/"correct"),str(payload)])
            bundle=p/"bundle"
            bundle.write_text(json.dumps({"messageSignature":{"messageDigest":{"algorithm":"SHA2_256","digest":base64.b64encode(hashlib.sha256(payload.read_bytes()).digest()).decode()},"signature":base64.b64encode(sig).decode()}}))
            self.assertEqual(verified_document(payload,bundle,p/"correct.pub"),self.doc)
            with self.assertRaises(subprocess.CalledProcessError):
                verified_document(payload,bundle,p/"wrong.pub")
            payload.write_bytes(payload.read_bytes()+b"\n")
            with self.assertRaises(ValueError):
                verified_document(payload,bundle,p/"correct.pub")
    def test_baseline(self):
        with self.assertRaises(ValueError):
            check(self.report,{"expires":"2000-01-01","high":[]})
        with self.assertRaises(ValueError):
            check(self.report,{"expires":"2099-01-01","high":[["a","b","c","CRITICAL","d"]]})
        for severity in ("HIGH","CRITICAL"):
            report=copy.deepcopy(self.report)
            report["Results"][0]["Vulnerabilities"][0]["Severity"]=severity
            self.assertTrue(check(report,{"expires":"2099-01-01","high":[]}))
