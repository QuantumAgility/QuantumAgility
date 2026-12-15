import base64
import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from signed_not_affected_gate import filter_documents, load_documents, installed_packages, main


class NotAffectedTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        evidence = self.root / "docs/security/e.md"
        evidence.parent.mkdir(parents=True)
        evidence.touch()
        self.purl = "pkg:deb/debian/dpkg@1.22.22?arch=amd64&distro=debian-13.8"
        self.s = dict(vulnerability={"name": "CVE-2026-91094"}, status="not_affected",
                      justification="vulnerable_code_not_present",
                      products=[dict(PkgName="dpkg", InstalledVersion="1.22.22",
                                     PURL=self.purl, variants=["runtime", "probe"])],
                      absent_packages=["dpkg-dev", "libdpkg-perl"], expires="2099-01-01",
                      impact_statement="Source code absent", evidence="docs/security/e.md")
        self.doc = dict(schema="qa-not-affected-vex-1", statements=[self.s])
        self.v = dict(VulnerabilityID="CVE-2026-91094", PkgName="dpkg",
                      InstalledVersion="1.22.22", Severity="HIGH", PkgIdentifier={"PURL": self.purl})
        other = dict(self.v, VulnerabilityID="CVE-2026-99999")
        self.report = {"Results": [{"Class": "os-pkgs", "Vulnerabilities": [self.v, other]}]}

    def apply(self, installed=()):
        return filter_documents(self.report, [("doc", "digest", self.doc)],
                                set(installed), "runtime", self.root, date(2026, 12, 15))

    def test_archive_identity(self):
        with patch("signed_not_affected_gate.verify", return_value="wrong"):
            with self.assertRaisesRegex(ValueError, "Archive identity"):
                installed_packages("archive", "docker", "config", {"dpkg-dev"})

    def test_report_identity(self):
        report = self.root / "report.json"
        report.write_text(json.dumps({"Metadata": {"ImageID": "wrong"}}))
        args = ["gate", str(report), "directory", "key", "config", "runtime",
                "output", "audit", "archive", "docker"]
        with patch("sys.argv", args):
            with self.assertRaisesRegex(ValueError, "Report identity"):
                main()

    def test_positive(self):
        report, audit = self.apply()
        self.assertEqual(len(report["Results"][0]["Vulnerabilities"]), 1)
        self.assertEqual(report["Results"][0]["Vulnerabilities"][0]["VulnerabilityID"], "CVE-2026-99999")
        self.assertEqual(audit[0]["CVE"], "CVE-2026-91094")

    def test_wrong_cve(self):
        self.s["vulnerability"]["name"] = "CVE-2026-88888"
        self.reject()

    def test_wrong_package(self):
        self.s["products"][0]["PkgName"] = "other"
        self.reject()

    def test_wrong_version(self):
        self.s["products"][0]["InstalledVersion"] = "wrong"
        self.reject()

    def test_wrong_purl(self):
        self.s["products"][0]["PURL"] += "x"
        self.reject()

    def test_wrong_variant(self):
        self.s["products"][0]["variants"] = ["wrong"]
        self.reject()

    def test_status(self):
        self.s["status"] = "fixed"
        self.reject()

    def test_justification(self):
        self.s["justification"] = "other"
        self.reject()

    def test_missing_expiry(self):
        del self.s["expires"]
        self.reject()

    def test_expired(self):
        self.s["expires"] = "2026-12-15"
        self.reject()

    def test_invalid_expiry(self):
        self.s["expires"] = "20990101"
        self.reject()

    def test_empty_absent(self):
        self.s["absent_packages"] = []
        self.reject()

    def test_installed(self):
        with self.assertRaises(ValueError):
            self.apply(["dpkg-dev"])

    def test_duplicate(self):
        self.doc["statements"].append(copy.deepcopy(self.s))
        self.reject()

    def test_duplicate_other_variant(self):
        self.s["products"][0]["variants"] = ["probe"]
        self.doc["statements"].append(copy.deepcopy(self.s))
        self.reject()

    def test_other_variant_not_filtered(self):
        self.s["products"][0]["variants"] = ["probe"]
        report, audit = self.apply()
        self.assertEqual(len(report["Results"][0]["Vulnerabilities"]), 2)
        self.assertEqual(audit, [])

    def test_unknown_field(self):
        self.s["extra"] = True
        self.reject()

    def test_unmatched(self):
        self.report["Results"][0]["Vulnerabilities"] = []
        self.reject()

    def test_critical(self):
        self.v["Severity"] = "CRITICAL"
        self.reject()

    def test_wrong_class(self):
        self.report["Results"][0]["Class"] = "lang-pkgs"
        self.reject()

    def reject(self):
        with self.assertRaises(ValueError):
            self.apply()

    def signed(self):
        directory = self.root / "not-affected"
        directory.mkdir()
        payload = directory / "test.openvex.json"
        payload.write_text(json.dumps(self.doc))
        for name in ("correct", "wrong"):
            subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                            "ec_paramgen_curve:P-256", "-out", str(self.root / name)], check=True)
            subprocess.run(["openssl", "pkey", "-in", str(self.root / name),
                            "-pubout", "-out", str(self.root / (name + ".pub"))], check=True)
        sig = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign",
                                       str(self.root / "correct"), str(payload)])
        bundle = directory / "test.sigstore.json"
        data = {"messageSignature": {"messageDigest": {"algorithm": "SHA2_256",
                "digest": base64.b64encode(hashlib.sha256(payload.read_bytes()).digest()).decode()},
                "signature": base64.b64encode(sig).decode()}}
        bundle.write_text(json.dumps(data))
        return directory, payload, bundle, data

    def test_signature(self):
        d, _, _, _ = self.signed()
        self.assertEqual(load_documents(d, self.root / "correct.pub")[0][2], self.doc)

    def test_wrong_key(self):
        d, _, _, _ = self.signed()
        with self.assertRaises(subprocess.CalledProcessError):
            load_documents(d, self.root / "wrong.pub")

    def test_payload_changed(self):
        d, p, _, _ = self.signed()
        p.write_bytes(p.read_bytes() + b" ")
        with self.assertRaises(ValueError):
            load_documents(d, self.root / "correct.pub")

    def test_digest(self):
        d, _, b, data = self.signed()
        data["messageSignature"]["messageDigest"]["digest"] = base64.b64encode(bytes(32)).decode()
        b.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            load_documents(d, self.root / "correct.pub")

    def test_bad_signature(self):
        d, _, b, data = self.signed()
        data["messageSignature"]["signature"] = base64.b64encode(b"bad").decode()
        b.write_text(json.dumps(data))
        with self.assertRaises(subprocess.CalledProcessError):
            load_documents(d, self.root / "correct.pub")

    def test_missing_bundle(self):
        d, _, b, _ = self.signed()
        b.unlink()
        with self.assertRaises(FileNotFoundError):
            load_documents(d, self.root / "correct.pub")

    def test_drafts_ignored(self):
        d = self.root / "drafts"
        d.mkdir()
        (d / "test.openvex.json").write_text("invalid")
        self.assertEqual(load_documents(self.root / "not-affected", self.root / "unused"), [])
