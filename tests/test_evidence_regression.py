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


DUAL = frozenset({"dual-v1"})

# Commit 3'te bilinçli olarak eklenen API alanları; bunların dışındaki her fark regresyondur
V013_API_ADDITIONS = {"format", "legacy", "assurance_label", "legacy_note", "signature_security"}
V014_API_ADDITIONS = {"format", "legacy", "accepted_policies", "timing_note", "signature_security"}
# Süre alanları ortama bağlıdır; eski (verify_ms) ve yeni (subprocess_wall_ms) adlar çıkarılır
TIMING_FIELDS = {"verify_ms", "subprocess_wall_ms"}


def to_baseline(result, additions):
    """Sonucu hardening öncesi kayıt formatına indirger; kriptografik içerik aynen korunur."""
    result = copy.deepcopy(result)
    for key in additions:
        result.pop(key, None)
    for signature in result.get("signatures", {}).values():
        for key in TIMING_FIELDS:
            signature.pop(key, None)
    return result


def verify_legacy(path, key):
    return verify_v013(path, key, allow_legacy=True, allow_test_keys=True)


def verify_dual(path, keys, accepted=DUAL):
    return verify_v014(path, keys, accepted_policies=accepted, allow_test_keys=True)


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
        result = verify_legacy(self.path("v013-classical.bundle.json"), self.public["Ed25519"])
        self.assertEqual(to_baseline(result, V013_API_ADDITIONS), self.expected["v013_classical"])
        # Legacy sonuç açıkça etiketlenir
        self.assertEqual((result["format"], result["legacy"], result["assurance_label"]), ("qa-wire-bundle-1", True, "legacy-v0.13-ed25519"))

    def test_v013_rejected_by_v014_verifier(self):
        keys = {"Ed25519": self.public["Ed25519"]}
        with self.assertRaises(SchemaError):
            verify_dual(self.path("v013-classical.bundle.json"), keys, frozenset({"classical-v1"}))

    def test_v013_report_tamper_rejected(self):
        def mutate(b):
            raw = bytearray(base64.b64decode(b["report"]))
            raw[100] ^= 1
            b["report"] = base64.b64encode(bytes(raw)).decode()
        with self.assertRaises(IntegrityError):
            verify_legacy(self.tampered("v013-classical.bundle.json", mutate), self.public["Ed25519"])

    def test_v013_manifest_tamper_rejected(self):
        def mutate(b):
            b["manifest"]["provenance"] = "live_capture"
        with self.assertRaises(SignatureInvalid):
            verify_legacy(self.tampered("v013-classical.bundle.json", mutate), self.public["Ed25519"])

    def test_v013_wrong_signer_rejected(self):
        with self.assertRaises(SignerError):
            verify_legacy(self.path("v013-classical.bundle.json"), self.public["ML-DSA-65"])

    # --- v0.14 dual-signature -----------------------------------------------
    def test_v014_dual_bundle_matches_baseline(self):
        result = verify_dual(self.path("v014-dual.bundle.json"), self.public)
        self.assertEqual(to_baseline(result, V014_API_ADDITIONS), self.expected["v014_dual"])
        self.assertEqual((result["format"], result["legacy"], result["accepted_policies"]), ("qa-wire-bundle-2", False, ["dual-v1"]))
        self.assertIn("not a cryptographic benchmark", result["timing_note"])
        self.assertTrue(all("verify_ms" not in sig for sig in result["signatures"].values()))

    def test_v014_single_policy_corpus_matches_baseline(self):
        cases = (
            ("v014-classical.bundle.json", "classical-v1", {"Ed25519": self.public["Ed25519"]}, "v014_classical"),
            ("v014-pq.bundle.json", "pq-v1", {"ML-DSA-65": self.public["ML-DSA-65"]}, "v014_pq"),
        )
        for name, policy, keys, expected in cases:
            with self.subTest(policy=policy):
                result = verify_dual(self.path(name), keys, frozenset({policy}))
                self.assertEqual(to_baseline(result, V014_API_ADDITIONS), self.expected[expected])

    def test_signature_security_labels(self):
        # Format legacy olmayabilir ama PQ imza durumu ayrıca raporlanır
        cases = (
            (verify_legacy(self.path("v013-classical.bundle.json"), self.public["Ed25519"]), True, ["Ed25519"], False),
            (verify_dual(self.path("v014-classical.bundle.json"), self.public, frozenset({"classical-v1"})), False, ["Ed25519"], False),
            (verify_dual(self.path("v014-pq.bundle.json"), self.public, frozenset({"pq-v1"})), False, ["ML-DSA-65"], True),
            (verify_dual(self.path("v014-dual.bundle.json"), self.public), False, ["Ed25519", "ML-DSA-65"], True),
        )
        for result, legacy, algorithms, pq in cases:
            with self.subTest(format=result["format"], algorithms=algorithms):
                security = result["signature_security"]
                self.assertEqual(result["legacy"], legacy)
                self.assertEqual(security["verified_algorithms"], algorithms)
                self.assertIs(security["pq_signature_verified"], pq)
                self.assertIs(security["classical_signature_verified"], "Ed25519" in algorithms)
                self.assertIn("does not mean", security["scope_note"])

    def test_v014_rejected_by_v013_verifier(self):
        with self.assertRaises(SchemaError):
            verify_legacy(self.path("v014-dual.bundle.json"), self.public["Ed25519"])

    def test_v014_not_accepted_under_other_policies(self):
        for policy in ("classical-v1", "pq-v1"):
            with self.subTest(policy=policy), self.assertRaises(PolicyError):
                verify_dual(self.path("v014-dual.bundle.json"), self.public, frozenset({policy}))

    def test_v014_each_signature_tamper_rejected(self):
        for alg in ("Ed25519", "ML-DSA-65"):
            def mutate(b, alg=alg):
                sig = bytearray(base64.b64decode(b["signatures"][alg]))
                sig[10] ^= 1
                b["signatures"][alg] = base64.b64encode(bytes(sig)).decode()
            with self.subTest(alg=alg), self.assertRaises(SignatureInvalid):
                verify_dual(self.tampered("v014-dual.bundle.json", mutate), self.public)

    def test_v014_missing_pq_signature_rejected(self):
        def mutate(b):
            del b["signatures"]["ML-DSA-65"]
        with self.assertRaises(PolicyError):
            verify_dual(self.tampered("v014-dual.bundle.json", mutate), self.public)

    def test_v014_manifest_tamper_rejected(self):
        def mutate(b):
            b["manifest"]["provenance"] = "live_capture"
        with self.assertRaises(SignatureInvalid):
            verify_dual(self.tampered("v014-dual.bundle.json", mutate), self.public)

    def test_v014_policy_field_is_signed(self):
        # dual bundle pq-v1 gibi gösterilirse kalan ML-DSA imzası değişmiş manifest'i doğrulamamalı
        def mutate(b):
            b["manifest"]["policy"] = "pq-v1"
            del b["manifest"]["signers"]["Ed25519"]
            del b["signatures"]["Ed25519"]
        keys = {"ML-DSA-65": self.public["ML-DSA-65"]}
        with self.assertRaises(SignatureInvalid):
            verify_dual(self.tampered("v014-dual.bundle.json", mutate), keys, frozenset({"pq-v1"}))

    # --- key lifecycle registry ----------------------------------------------
    def test_registry_verifies_and_revocation_blocks(self):
        registry = Registry(Path(self.tmp.name) / f"registry-{os.getpid()}.json")
        kids = {alg: registry.register(alg, self.public[alg], allow_test_keys=True) for alg in ("Ed25519", "ML-DSA-65")}
        for kid in kids.values():
            registry.activate(kid)
        result = registry.verify(self.path("v014-dual.bundle.json"), accepted_policies=DUAL, allow_test_keys=True)
        self.assertEqual(to_baseline(result, V014_API_ADDITIONS), self.expected["v014_dual"])
        registry.revoke(kids["ML-DSA-65"], "regression test")
        with self.assertRaises(SignerError):
            registry.verify(self.path("v014-dual.bundle.json"), accepted_policies=DUAL, allow_test_keys=True)


if __name__ == "__main__":
    unittest.main()
