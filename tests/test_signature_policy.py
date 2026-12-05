"""İmza politikası, downgrade ve güvenilir anahtar testleri.

Kabul edilen politikalar her zaman doğrulayıcıdan gelir. Bu testler bundle'ın
kendi kabul politikasını seçemediğini ve klasik imzaya düşürme girişimlerinin
belirli hata sınıflarıyla reddedildiğini doğrular.
"""
import base64
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from evidence_bundle import KNOWN_TEST_KEY_FINGERPRINTS, canonical, crypto, verify as verify_v013
from evidence_errors import PolicyError, SchemaError, SignatureInvalid, SignerError
from key_lifecycle import Registry
from pq_signing import POLICIES, identity, verify as verify_v014
from strict_json import StrictJSONError
from fixtures.make_evidence_fixtures import FIXTURE_DIR, bundle_v014, write_keys

DUAL = frozenset({"dual-v1"})


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL 3.5+ gerekli")
class SignaturePolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="qa-policy-")
        cls.dir = Path(cls.tmp.name)
        cls.private, cls.public = write_keys(cls.dir)
        cls.raw_report = base64.b64decode(json.loads((FIXTURE_DIR / "v014-dual.bundle.json").read_bytes())["report"])
        # Fixture anahtarlarıyla sıfırdan imzalanmış tek politikalı bundle'lar (deterministik)
        for policy in ("classical-v1", "pq-v1"):
            bundle = bundle_v014(cls.raw_report, cls.private, cls.dir, policy)
            (cls.dir / f"{policy}.bundle.json").write_bytes(canonical(bundle))
        # Fixture listesinde olmayan, rastgele üretilmiş ve hiç güvenilmemiş bir Ed25519 anahtarı
        stranger = cls.dir / "stranger.pem"
        crypto(["genpkey", "-algorithm", "Ed25519", "-out", str(stranger)])
        cls.stranger_pub = cls.dir / "stranger.pub"
        cls.stranger_pub.write_bytes(crypto(["pkey", "-in", str(stranger), "-pubout"]))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def bundle(self, name):
        return FIXTURE_DIR / name if name.startswith("v01") else self.dir / name

    def verify(self, name, keys=None, accepted=DUAL):
        return verify_v014(self.bundle(name), self.public if keys is None else keys, accepted_policies=accepted, allow_test_keys=True)

    def mutated(self, name, mutate):
        data = json.loads(self.bundle(name).read_bytes())
        mutate(data)
        out = self.dir / f"mut-{self.id().rsplit('.', 1)[-1]}.json"
        out.write_bytes(canonical(data))
        return out

    # --- downgrade senaryoları ------------------------------------------------
    def test_fresh_classical_bundle_rejected_under_dual(self):
        # Güvenilir Ed25519 anahtarıyla geçerli imzalı classical-v1 bundle
        self.assertEqual(self.verify("classical-v1.bundle.json", accepted=frozenset({"classical-v1"}))["policy"], "classical-v1")
        with self.assertRaisesRegex(PolicyError, "not accepted"):
            self.verify("classical-v1.bundle.json")

    def test_stripped_pq_signature_with_relabelled_policy(self):
        def mutate(b):
            b["manifest"]["policy"] = "classical-v1"
            del b["manifest"]["signers"]["ML-DSA-65"]
            del b["signatures"]["ML-DSA-65"]
        tampered = self.mutated("v014-dual.bundle.json", mutate)
        # Doğrulayıcı yalnızca dual kabul ediyorsa politika kontrolü reddeder
        with self.assertRaisesRegex(PolicyError, "not accepted"):
            verify_v014(tampered, self.public, accepted_policies=DUAL, allow_test_keys=True)
        # classical da kabul edilse bile Ed25519 imzası değişmiş manifest'i doğrulamaz
        with self.assertRaises(SignatureInvalid):
            verify_v014(tampered, self.public, accepted_policies=frozenset({"dual-v1", "classical-v1"}), allow_test_keys=True)

    def test_stripped_pq_signature_without_relabel(self):
        def mutate(b):
            del b["signatures"]["ML-DSA-65"]
        with self.assertRaisesRegex(PolicyError, "signature set"):
            verify_v014(self.mutated("v014-dual.bundle.json", mutate), self.public, accepted_policies=DUAL, allow_test_keys=True)

    def test_policy_field_is_covered_by_signature(self):
        # dual bundle pq-v1 olarak gösterilir; kalan ML-DSA imzası yeni manifest'i doğrulamamalı
        def mutate(b):
            b["manifest"]["policy"] = "pq-v1"
            del b["manifest"]["signers"]["Ed25519"]
            del b["signatures"]["Ed25519"]
        with self.assertRaises(SignatureInvalid):
            verify_v014(self.mutated("v014-dual.bundle.json", mutate), self.public, accepted_policies=frozenset({"pq-v1"}), allow_test_keys=True)

    def test_duplicate_policy_key_rejected(self):
        raw = self.bundle("v014-dual.bundle.json").read_bytes()
        out = self.dir / "dup-policy.json"
        out.write_bytes(raw.replace(b'"policy":"dual-v1"', b'"policy":"classical-v1","policy":"dual-v1"', 1))
        with self.assertRaisesRegex(StrictJSONError, "duplicate"):
            verify_v014(out, self.public, accepted_policies=frozenset(POLICIES), allow_test_keys=True)

    def test_unknown_bundle_policy_rejected(self):
        def mutate(b):
            b["manifest"]["policy"] = "dual-v2"
        with self.assertRaisesRegex(PolicyError, "unknown bundle policy"):
            verify_v014(self.mutated("v014-dual.bundle.json", mutate), self.public, accepted_policies=frozenset(POLICIES), allow_test_keys=True)

    # --- birden fazla kabul edilen politika -----------------------------------
    def test_multiple_accepted_policies(self):
        accepted = frozenset({"dual-v1", "pq-v1"})
        dual = self.verify("v014-dual.bundle.json", accepted=accepted)
        pq = self.verify("pq-v1.bundle.json", accepted=accepted)
        self.assertEqual((dual["policy"], sorted(dual["signatures"])), ("dual-v1", ["Ed25519", "ML-DSA-65"]))
        self.assertEqual((pq["policy"], sorted(pq["signatures"])), ("pq-v1", ["ML-DSA-65"]))
        self.assertEqual(dual["accepted_policies"], ["dual-v1", "pq-v1"])
        # pq-v1 bundle'ı için yalnızca ML-DSA anahtarı yeterli; fazladan anahtar sorun değil
        self.assertTrue(self.verify("pq-v1.bundle.json", keys={"ML-DSA-65": self.public["ML-DSA-65"]}, accepted=accepted)["signatures"]["ML-DSA-65"]["verified"])
        with self.assertRaisesRegex(PolicyError, "not accepted"):
            self.verify("classical-v1.bundle.json", accepted=accepted)

    # --- accepted_policies doğrulaması ----------------------------------------
    def test_empty_or_unknown_accepted_policies_rejected(self):
        for accepted in (frozenset(), frozenset({"dual-v2"}), frozenset({"dual-v1", "legacy"}), frozenset({1})):
            with self.subTest(accepted=accepted), self.assertRaises(PolicyError):
                self.verify("v014-dual.bundle.json", accepted=accepted)

    def test_accepted_policies_must_be_frozenset_keyword(self):
        path = self.bundle("v014-dual.bundle.json")
        for accepted in ("dual-v1", {"dual-v1"}, ["dual-v1"], None):
            with self.subTest(accepted=accepted), self.assertRaises(TypeError):
                verify_v014(path, self.public, accepted_policies=accepted, allow_test_keys=True)
        with self.assertRaises(TypeError):
            verify_v014(path, self.public, allow_test_keys=True)
        with self.assertRaises(TypeError):
            verify_v014(path, self.public, DUAL)

    def test_registry_requires_accepted_policies(self):
        registry = Registry(self.dir / "registry-kw.json")
        with self.assertRaises(TypeError):
            registry.verify(self.bundle("v014-dual.bundle.json"))
        with self.assertRaises(PolicyError):
            registry.verify(self.bundle("v014-dual.bundle.json"), accepted_policies=frozenset())

    # --- güvenilir anahtarlar -------------------------------------------------
    def test_missing_trusted_key_rejected(self):
        with self.assertRaisesRegex(SignerError, "missing trusted key: ML-DSA-65"):
            self.verify("v014-dual.bundle.json", keys={"Ed25519": self.public["Ed25519"]})

    def test_wrong_algorithm_key_rejected(self):
        swapped = {"Ed25519": self.public["ML-DSA-65"], "ML-DSA-65": self.public["Ed25519"]}
        with self.assertRaisesRegex(SignerError, "wrong key algorithm"):
            self.verify("v014-dual.bundle.json", keys=swapped)

    def test_untrusted_key_rejected(self):
        keys = {"Ed25519": self.stranger_pub, "ML-DSA-65": self.public["ML-DSA-65"]}
        with self.assertRaisesRegex(SignerError, "untrusted signer"):
            self.verify("v014-dual.bundle.json", keys=keys)
        with self.assertRaisesRegex(SignerError, "signer mismatch"):
            verify_v013(FIXTURE_DIR / "v013-classical.bundle.json", self.stranger_pub, allow_legacy=True)

    def test_unreadable_key_rejected(self):
        junk = self.dir / "junk.pub"
        junk.write_text("not a key")
        with self.assertRaisesRegex(SignerError, "unreadable"):
            self.verify("v014-dual.bundle.json", keys={"Ed25519": junk, "ML-DSA-65": self.public["ML-DSA-65"]})

    def test_keys_must_be_dict(self):
        with self.assertRaises(TypeError):
            self.verify("v014-dual.bundle.json", keys=[self.public["Ed25519"]])

    # --- bilinen test anahtarları (ek savunma) ---------------------------------
    def test_fixture_fingerprints_match_denylist(self):
        fingerprints = {identity(self.public[a], a) for a in ("Ed25519", "ML-DSA-65")}
        self.assertEqual(fingerprints, set(KNOWN_TEST_KEY_FINGERPRINTS))

    def test_known_test_keys_rejected_by_default(self):
        with self.assertRaisesRegex(SignerError, "test key"):
            verify_v014(self.bundle("v014-dual.bundle.json"), self.public, accepted_policies=DUAL)
        with self.assertRaisesRegex(SignerError, "test key"):
            verify_v013(FIXTURE_DIR / "v013-classical.bundle.json", self.public["Ed25519"], allow_legacy=True)

    def test_known_test_keys_cannot_enter_registry(self):
        registry = Registry(self.dir / "registry-deny.json")
        for alg in ("Ed25519", "ML-DSA-65"):
            with self.subTest(alg=alg), self.assertRaisesRegex(SignerError, "test key"):
                registry.register(alg, self.public[alg])
        self.assertFalse((self.dir / "registry-deny.json").exists())

    def test_untrusted_key_still_rejected_when_test_keys_allowed(self):
        # Denylist güven kaynağı değildir: allow_test_keys=True yalnızca listeyi devre dışı bırakır
        keys = {"Ed25519": self.stranger_pub, "ML-DSA-65": self.public["ML-DSA-65"]}
        with self.assertRaisesRegex(SignerError, "untrusted signer"):
            verify_v014(self.bundle("v014-dual.bundle.json"), keys, accepted_policies=DUAL, allow_test_keys=True)

    # --- v0.13 legacy ve v0.14 classical-v1 ayrımı ------------------------------
    def test_legacy_requires_explicit_opt_in(self):
        path = FIXTURE_DIR / "v013-classical.bundle.json"
        with self.assertRaisesRegex(PolicyError, "allow_legacy"):
            verify_v013(path, self.public["Ed25519"], allow_legacy=False, allow_test_keys=True)
        with self.assertRaises(TypeError):
            verify_v013(path, self.public["Ed25519"], allow_test_keys=True)
        with self.assertRaises(TypeError):
            verify_v013(path, self.public["Ed25519"], allow_legacy="yes", allow_test_keys=True)

    def test_legacy_and_classical_v1_are_distinct(self):
        legacy = verify_v013(FIXTURE_DIR / "v013-classical.bundle.json", self.public["Ed25519"], allow_legacy=True, allow_test_keys=True)
        classical = self.verify("classical-v1.bundle.json", accepted=frozenset({"classical-v1"}))
        self.assertEqual((legacy["format"], legacy["legacy"], legacy["assurance_label"]), ("qa-wire-bundle-1", True, "legacy-v0.13-ed25519"))
        self.assertNotIn("policy", legacy)
        self.assertEqual((classical["format"], classical["legacy"], classical["policy"]), ("qa-wire-bundle-2", False, "classical-v1"))
        # Hiçbir format diğerinin doğrulayıcısından geçmez
        with self.assertRaises(SchemaError):
            verify_v013(self.bundle("classical-v1.bundle.json"), self.public["Ed25519"], allow_legacy=True, allow_test_keys=True)
        with self.assertRaises(SchemaError):
            verify_v014(FIXTURE_DIR / "v013-classical.bundle.json", self.public, accepted_policies=frozenset(POLICIES), allow_test_keys=True)


if __name__ == "__main__":
    unittest.main()
