"""3c: tip kontrolleri, anahtar anlık görüntüsü (TOCTOU), OpenSSL karar ayrımı ve statik kontrol."""
import base64
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import evidence_bundle
import pq_signing
from evidence_bundle import SIGNATURE_BYTES, canonical, crypto, load_public_key, openssl_verify
from evidence_errors import PolicyError, SchemaError, SignatureInvalid, SignerError, VerifierFailure
from key_lifecycle import Registry
from pq_signing import verify as verify_v014
from fixtures.make_evidence_fixtures import FIXTURE_DIR, write_keys
from tools.check_test_key_usage import violations

DUAL = frozenset({"dual-v1"})
ALL = frozenset(pq_signing.POLICIES)


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL 3.5+ gerekli")
class VerifierRobustnessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="qa-robust-")
        cls.dir = Path(cls.tmp.name)
        cls.private, cls.public = write_keys(cls.dir)
        cls.dual = FIXTURE_DIR / "v014-dual.bundle.json"
        cls.registry = Registry(cls.dir / "registry.json")
        for alg in ("Ed25519", "ML-DSA-65"):
            cls.registry.activate(cls.registry.register(alg, cls.public[alg], allow_test_keys=True))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def write(self, name, document):
        path = self.dir / name
        path.write_text(document if isinstance(document, str) else json.dumps(document))
        return path

    # --- Registry.verify tip kontrolleri --------------------------------------
    def test_registry_rejects_invalid_root_and_manifest_types(self):
        for i, doc in enumerate(("[]", "null", "1", '"x"', '{"manifest":[]}', '{"manifest":null}', '{"manifest":"m"}', "{}")):
            with self.subTest(doc=doc), self.assertRaises(SchemaError):
                self.registry.verify(self.write(f"root-{i}.json", doc), accepted_policies=ALL, allow_test_keys=True)

    def test_registry_rejects_invalid_policy_types(self):
        # Liste ve sözlük hashlenemez; eskiden TypeError ile çöküyordu
        for i, policy in enumerate((["dual-v1"], {"dual-v1": 1}, None, 1, True, 1.5)):
            doc = {"manifest": {"policy": policy, "signers": {}}}
            with self.subTest(policy=policy), self.assertRaises(SchemaError):
                self.registry.verify(self.write(f"policy-{i}.json", doc), accepted_policies=ALL, allow_test_keys=True)

    def test_registry_rejects_unknown_policy_and_bad_signers(self):
        with self.assertRaises(PolicyError):
            self.registry.verify(self.write("unknown.json", {"manifest": {"policy": "dual-v2", "signers": {}}}), accepted_policies=ALL, allow_test_keys=True)
        data = json.loads(self.dual.read_bytes())
        data["manifest"]["signers"]["Ed25519"] = ["not", "a", "kid"]
        with self.assertRaises(SchemaError):
            self.registry.verify(self.write("bad-signer.json", canonical(data).decode()), accepted_policies=DUAL, allow_test_keys=True)

    def test_verifier_rejects_invalid_policy_types(self):
        for i, policy in enumerate((["dual-v1"], None, {"a": 1})):
            data = json.loads(self.dual.read_bytes())
            data["manifest"]["policy"] = policy
            with self.subTest(policy=policy), self.assertRaises(SchemaError):
                verify_v014(self.write(f"v-policy-{i}.json", canonical(data).decode()), self.public, accepted_policies=ALL, allow_test_keys=True)

    def test_registry_still_verifies_valid_bundle(self):
        result = self.registry.verify(self.dual, accepted_policies=DUAL, allow_test_keys=True)
        self.assertTrue(result["signature_security"]["pq_signature_verified"])

    # --- TOCTOU: anahtar dosyası bir kez okunur ---------------------------------
    def test_each_key_file_read_once(self):
        real = evidence_bundle.read_key_file
        with mock.patch("evidence_bundle.read_key_file", side_effect=real) as spy:
            verify_v014(self.dual, self.public, accepted_policies=DUAL, allow_test_keys=True)
        self.assertEqual(sorted(str(c.args[0]) for c in spy.call_args_list), sorted(str(p) for p in self.public.values()))

    def test_key_swap_after_fingerprint_does_not_change_verdict(self):
        # Parmak izi alındıktan hemen sonra dosya güvenilmeyen bir anahtarla değiştirilir;
        # doğrulama hâlâ ilk okunan DER ile yapılmalıdır
        keys = {}
        for alg, path in self.public.items():
            copy = self.dir / f"swap-{alg}.pub"
            copy.write_bytes(path.read_bytes())
            keys[alg] = copy
        stranger = self.dir / "stranger-swap.pem"
        crypto(["genpkey", "-algorithm", "Ed25519", "-out", str(stranger)])
        stranger_pub = crypto(["pkey", "-in", str(stranger), "-pubout"])
        real = pq_signing.public_der

        def snapshot_then_swap(path, private=False):
            der = real(path, private)
            Path(path).write_bytes(stranger_pub)
            return der

        with mock.patch("pq_signing.public_der", side_effect=snapshot_then_swap):
            result = verify_v014(self.dual, keys, accepted_policies=DUAL, allow_test_keys=True)
        self.assertTrue(all(sig["verified"] for sig in result["signatures"].values()))
        self.assertEqual(keys["Ed25519"].read_bytes(), stranger_pub)

    def test_register_reads_key_once(self):
        registry = Registry(self.dir / "registry-once.json")
        real = evidence_bundle.read_key_file
        with mock.patch("evidence_bundle.read_key_file", side_effect=real) as spy:
            registry.register("Ed25519", self.public["Ed25519"], allow_test_keys=True)
        self.assertEqual(spy.call_count, 1)

    def test_oversized_key_file_rejected(self):
        big = self.write("big.pub", "A" * (evidence_bundle.MAX_KEY_FILE + 1))
        with self.assertRaisesRegex(SignerError, "too large"):
            load_public_key(big, "Ed25519")

    # --- OpenSSL karar ayrımı ---------------------------------------------------
    def der_and_signature(self):
        data = json.loads(self.dual.read_bytes())
        der, _ = load_public_key(self.public["Ed25519"], "Ed25519")
        return der, canonical(data["manifest"]), base64.b64decode(data["signatures"]["Ed25519"])

    def test_real_verdicts(self):
        der, message, signature = self.der_and_signature()
        self.assertIsInstance(openssl_verify(der, "Ed25519", message, signature), float)
        flipped = bytearray(signature)
        flipped[5] ^= 1
        with self.assertRaisesRegex(SignatureInvalid, "verification failed"):
            openssl_verify(der, "Ed25519", message, bytes(flipped))

    def test_malformed_signature_length_is_invalid(self):
        der, message, signature = self.der_and_signature()
        for alg, size in SIGNATURE_BYTES.items():
            with self.subTest(alg=alg), self.assertRaisesRegex(SignatureInvalid, "length"):
                openssl_verify(der, alg, message, b"\0" * (size - 1))

    def test_operational_failures_are_not_invalid_signatures(self):
        der, message, signature = self.der_and_signature()
        failures = (
            subprocess.TimeoutExpired(["openssl"], 15),
            FileNotFoundError("openssl"),
            subprocess.CompletedProcess([], 1, b"", b"pkeyutl: unable to load provider"),
            subprocess.CompletedProcess([], 1, b"", b"pkeyutl: Error loading key"),
            subprocess.CompletedProcess([], 0, b"", b""),
            subprocess.CompletedProcess([], 0, b"Signature Verification Failure\n", b""),
            subprocess.CompletedProcess([], 2, b"Signature Verification Failure\n", b""),
            subprocess.CompletedProcess([], -9, b"", b""),
        )
        for outcome in failures:
            effect = {"side_effect": outcome} if isinstance(outcome, BaseException) else {"return_value": outcome}
            with self.subTest(outcome=repr(outcome)[:60]), mock.patch("evidence_bundle.subprocess.run", **effect):
                with self.assertRaises(VerifierFailure):
                    openssl_verify(der, "Ed25519", message, signature)

    def test_verifier_failure_is_not_a_value_error(self):
        # ValueError'ı "beklenen ret" sayan kod belirsiz sonucu başarılı ret saymamalı
        self.assertFalse(issubclass(VerifierFailure, ValueError))
        self.assertFalse(issubclass(VerifierFailure, SignatureInvalid))


class TestKeyUsageCheckTests(unittest.TestCase):
    def scan(self, files):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, body in files.items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text(body)
            return violations(root)

    def test_repository_has_no_violations(self):
        self.assertEqual(violations(Path(__file__).resolve().parent.parent), [])

    def test_detects_enabled_test_keys_outside_tests(self):
        found = self.scan({
            "app.py": "verify(b, k, accepted_policies=P, allow_test_keys=True)\n",
            "pkg/mod.py": "flag = cond\nverify(b, k, allow_test_keys=flag)\n",
            "kw.py": "verify(b, **{'allow_test_keys': True})\n",
        })
        self.assertEqual(len(found), 3)

    def test_allows_false_passthrough_and_tests(self):
        found = self.scan({
            "lib.py": "def f(allow_test_keys=False):\n    g(allow_test_keys=allow_test_keys)\n    g(allow_test_keys=False)\n",
            "tests/test_x.py": "verify(allow_test_keys=True)\n",
            "scans/test_y.py": "verify(allow_test_keys=True)\n",
        })
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
