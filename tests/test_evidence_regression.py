"""Evidence bundle regression corpus testleri.

v0.13 (qa-wire-bundle-1, yalnızca Ed25519) ve v0.14 (qa-wire-bundle-2, dual-v1)
formatları ayrı ayrı doğrulanır. Beklenen sonuçlar hardening öncesi koddan
kaydedilmiştir; sonraki commit'ler bu sonuçları değiştirmemelidir.
"""
import base64
import copy
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from evidence_bundle import canonical, verify as verify_v013
from evidence_errors import IntegrityError, PolicyError, SchemaError, SignatureInvalid, SignerError
from pq_signing import verify as verify_v014
from key_lifecycle import Registry
from fixtures.make_evidence_fixtures import FIXTURE_DIR, build, write_keys

OPENSSL_AVAILABLE = shutil.which("openssl") is not None
EXPECTED = FIXTURE_DIR / "expected-results.json"


def without_timings(result):
    # Süre ölçümleri ortama bağlıdır; regresyon karşılaştırmasından çıkarılır
    result = copy.deepcopy(result)
    for signature in result.get("signatures", {}).values():
        signature.pop("verify_ms", None)
    return result


@unittest.skipUnless(OPENSSL_AVAILABLE, "OpenSSL 3.5+ gerekli")
class EvidenceRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="qa-regression-")
        cls.private, cls.public = write_keys(cls.tmp.name)
        cls.expected = json.loads(EXPECTED.read_text())

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def path(self, name):
        return FIXTURE_DIR / name

    def tampered(self, name, mutate):
        bundle = json.loads(self.path(name).read_bytes())
        mutate(bundle)
        out = Path(self.tmp.name) / f"tampered-{self.id()}.json"
        out.write_bytes(canonical(bundle))
        return out

    # --- tekrar üretilebilirlik ---------------------------------------------
    def test_fixtures_are_byte_reproducible(self):
        for name, data in build().items():
            self.assertEqual(self.path(name).read_bytes(), data, name)

    # --- v0.13 legacy Ed25519 -------------------------------------------------
    def test_v013_legacy_bundle_matches_baseline(self):
        result = verify_v013(self.path("v013-classical.bundle.json"), self.public["Ed25519"])
        self.assertEqual(result, self.expected["v013_classical"])

    def test_v013_rejected_by_v014_verifier(self):
        keys = {"Ed25519": self.public["Ed25519"]}
        with self.assertRaises(SchemaError):
            verify_v014(self.path("v013-classical.bundle.json"), keys, "classical-v1")

    def test_v013_report_tamper_rejected(self):
        def mutate(b):
            raw = bytearray(base64.b64decode(b["report"]))
            raw[100] ^= 1
            b["report"] = base64.b64encode(bytes(raw)).decode()
        with self.assertRaises(IntegrityError):
            verify_v013(self.tampered("v013-classical.bundle.json", mutate), self.public["Ed25519"])

    def test_v013_manifest_tamper_rejected(self):
        def mutate(b):
            b["manifest"]["provenance"] = "live_capture"
        with self.assertRaises(SignatureInvalid):
            verify_v013(self.tampered("v013-classical.bundle.json", mutate), self.public["Ed25519"])

    def test_v013_wrong_signer_rejected(self):
        with self.assertRaises(SignerError):
            verify_v013(self.path("v013-classical.bundle.json"), self.public["ML-DSA-65"])

    # --- v0.14 dual-signature -----------------------------------------------
    def test_v014_dual_bundle_matches_baseline(self):
        result = verify_v014(self.path("v014-dual.bundle.json"), self.public, "dual-v1")
        self.assertEqual(without_timings(result), self.expected["v014_dual"])

    def test_v014_rejected_by_v013_verifier(self):
        with self.assertRaises(SchemaError):
            verify_v013(self.path("v014-dual.bundle.json"), self.public["Ed25519"])

    def test_v014_not_accepted_under_other_policies(self):
        for policy in ("classical-v1", "pq-v1"):
            with self.subTest(policy=policy), self.assertRaises(PolicyError):
                verify_v014(self.path("v014-dual.bundle.json"), self.public, policy)

    def test_v014_each_signature_tamper_rejected(self):
        for alg in ("Ed25519", "ML-DSA-65"):
            def mutate(b, alg=alg):
                sig = bytearray(base64.b64decode(b["signatures"][alg]))
                sig[10] ^= 1
                b["signatures"][alg] = base64.b64encode(bytes(sig)).decode()
            with self.subTest(alg=alg), self.assertRaises(SignatureInvalid):
                verify_v014(self.tampered("v014-dual.bundle.json", mutate), self.public, "dual-v1")

    def test_v014_missing_pq_signature_rejected(self):
        def mutate(b):
            del b["signatures"]["ML-DSA-65"]
        with self.assertRaises(PolicyError):
            verify_v014(self.tampered("v014-dual.bundle.json", mutate), self.public, "dual-v1")

    def test_v014_manifest_tamper_rejected(self):
        def mutate(b):
            b["manifest"]["provenance"] = "live_capture"
        with self.assertRaises(SignatureInvalid):
            verify_v014(self.tampered("v014-dual.bundle.json", mutate), self.public, "dual-v1")

    def test_v014_policy_field_is_signed(self):
        # dual bundle pq-v1 gibi gösterilirse kalan ML-DSA imzası değişmiş manifest'i doğrulamamalı
        def mutate(b):
            b["manifest"]["policy"] = "pq-v1"
            del b["manifest"]["signers"]["Ed25519"]
            del b["signatures"]["Ed25519"]
        keys = {"ML-DSA-65": self.public["ML-DSA-65"]}
        with self.assertRaises(SignatureInvalid):
            verify_v014(self.tampered("v014-dual.bundle.json", mutate), keys, "pq-v1")

    # --- key lifecycle registry ----------------------------------------------
    def test_registry_verifies_and_revocation_blocks(self):
        registry = Registry(Path(self.tmp.name) / f"registry-{os.getpid()}.json")
        kids = {alg: registry.register(alg, self.public[alg]) for alg in ("Ed25519", "ML-DSA-65")}
        for kid in kids.values():
            registry.activate(kid)
        result = registry.verify(self.path("v014-dual.bundle.json"), "dual-v1")
        self.assertEqual(without_timings(result), self.expected["v014_dual"])
        registry.revoke(kids["ML-DSA-65"], "regression test")
        with self.assertRaises(SignerError):
            registry.verify(self.path("v014-dual.bundle.json"), "dual-v1")


if __name__ == "__main__":
    unittest.main()
