import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "tools")
)

from signed_package_gate import (
    validate_policy,
    filter_report,
    CVES,
    VERSION,
)
from security_gate import check


class SignedPackageGateTests(unittest.TestCase):

    def setUp(self):
        self.policy = json.loads(
            Path(
                "security/vex/packages/"
                "openssh-debian13-amd64.json"
            ).read_text()
        )

        self.image = "sha256:" + "a" * 64

        self.report = {
            "SchemaVersion": 2,
            "Metadata": {
                "ImageID": self.image,
                "OS": {"Family": "debian", "Name": "13.8"}
            },
            "Results": [{
                "Class": "os-pkgs",
                "Type": "debian",
                "Vulnerabilities": [{
                    "VulnerabilityID": cve,
                    "PkgName": package,
                    "InstalledVersion": VERSION,
                    "Severity": "CRITICAL",
                    "PkgIdentifier": {
                        "PURL": (
                            f"pkg:deb/debian/{package}"
                            "@10.6p2-1~bpo13%2B1"
                            "?arch=amd64&distro=debian-13.8&epoch=1"
                        )
                    }
                } for cve in sorted(CVES)
                  for package in (
                      "openssh-client", "openssh-common"
                  )]
            }]
        }

    def test_valid_policy(self):
        validate_policy(self.policy)

    def test_expired_policy(self):
        self.policy["created"] = "2020-01-01T00:00:00+00:00"
        self.policy["expires"] = "2020-03-01T00:00:00+00:00"

        with self.assertRaises(ValueError):
            validate_policy(self.policy)

    def test_wrong_architecture(self):
        self.policy["architecture"] = "arm64"

        with self.assertRaises(ValueError):
            validate_policy(self.policy)

    def test_wrong_version(self):
        self.policy["packages"]["openssh-client"]["version"] = "wrong"

        with self.assertRaises(ValueError):
            validate_policy(self.policy)

    def test_wrong_source(self):
        self.policy["packages"]["openssh-client"]["source"] = "unknown"

        with self.assertRaises(ValueError):
            validate_policy(self.policy)

    def test_extra_cve(self):
        self.policy["advisories"]["CVE-2099-99999"] = {}

        with self.assertRaises(ValueError):
            validate_policy(self.policy)

    def test_missing_package(self):
        del self.policy["packages"]["openssh-common"]

        with self.assertRaises(ValueError):
            validate_policy(self.policy)

    def test_wrong_distribution(self):
        self.report["Metadata"]["OS"]["Family"] = "ubuntu"

        with self.assertRaises(ValueError):
            filter_report(self.report, self.image)

    def test_duplicate_vulnerability(self):
        records = self.report["Results"][0]["Vulnerabilities"]
        records.append(copy.deepcopy(records[0]))

        with self.assertRaisesRegex(ValueError, "Duplicate"):
            filter_report(self.report, self.image)

    def test_wrong_image(self):
        with self.assertRaises(ValueError):
            filter_report(self.report, "sha256:" + "b" * 64)

    def test_exact_scope(self):
        filtered, removed = filter_report(
            copy.deepcopy(self.report), self.image
        )

        self.assertEqual(len(removed), 12)
        self.assertFalse(
            filtered["Results"][0]["Vulnerabilities"]
        )

    def test_new_critical_retained(self):
        extra = copy.deepcopy(
            self.report["Results"][0]["Vulnerabilities"][0]
        )
        extra["VulnerabilityID"] = "CVE-2099-99999"

        self.report["Results"][0]["Vulnerabilities"].append(extra)

        filtered, removed = filter_report(
            self.report, self.image
        )

        self.assertEqual(len(removed), 12)
        self.assertTrue(check(filtered, {
            "expires": "2099-01-01",
            "high": []
        }))

    def test_wrong_purl_retained(self):
        self.report["Results"][0]["Vulnerabilities"][0][
            "PkgIdentifier"
        ]["PURL"] = "wrong"

        filtered, removed = filter_report(
            self.report, self.image
        )

        self.assertEqual(len(removed), 11)
        self.assertTrue(check(filtered, {
            "expires": "2099-01-01",
            "high": []
        }))

    def test_wrong_installed_version_retained(self):
        self.report["Results"][0]["Vulnerabilities"][0][
            "InstalledVersion"
        ] = "wrong"

        filtered, removed = filter_report(
            self.report, self.image
        )

        self.assertEqual(len(removed), 11)
        self.assertTrue(check(filtered, {
            "expires": "2099-01-01",
            "high": []
        }))


if __name__ == "__main__":
    unittest.main()
