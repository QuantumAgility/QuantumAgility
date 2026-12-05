"""strict_json ve verifier'ların katı JSON davranışı için testler."""
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from strict_json import StrictJSONError, strict_loads
from evidence_bundle import verify as verify_v013
from pq_signing import verify as verify_v014
from key_lifecycle import Registry
from fixtures.make_evidence_fixtures import FIXTURE_DIR, write_keys


class StrictLoadsTests(unittest.TestCase):
    def test_valid_document_matches_stdlib(self):
        doc = '{"a":1,"b":[{"c":"ç","d":null}],"e":{"f":true,"g":-1.5e3}}'
        self.assertEqual(strict_loads(doc), json.loads(doc))
        self.assertEqual(strict_loads(doc.encode()), json.loads(doc))

    def test_duplicate_key_rejected(self):
        with self.assertRaises(StrictJSONError):
            strict_loads('{"policy":"classical-v1","policy":"dual-v1"}')

    def test_nested_duplicate_key_rejected(self):
        for doc in (
            '{"manifest":{"signers":{"Ed25519":"a","Ed25519":"b"}}}',
            '{"cases":[{"group":"X25519"},{"group":"X25519","group":"X25519MLKEM768"}]}',
        ):
            with self.subTest(doc=doc), self.assertRaises(StrictJSONError):
                strict_loads(doc)

    def test_same_key_in_sibling_objects_allowed(self):
        self.assertEqual(strict_loads('[{"a":1},{"a":2}]'), [{"a": 1}, {"a": 2}])

    def test_non_standard_constants_rejected(self):
        for constant in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(constant=constant), self.assertRaises(StrictJSONError):
                strict_loads('{"report_bytes":%s}' % constant)
            with self.subTest(constant=constant, nested=True), self.assertRaises(StrictJSONError):
                strict_loads('{"a":[1,{"b":%s}]}' % constant)

    def test_encoding_rules(self):
        with self.assertRaises(StrictJSONError):
            strict_loads(b'\xef\xbb\xbf{"a":1}')
        with self.assertRaises(StrictJSONError):
            strict_loads('{"a":1}'.encode("utf-16"))
        with self.assertRaises(StrictJSONError):
            strict_loads(b'{"a":"\xff"}')
        with self.assertRaises(TypeError):
            strict_loads(None)

    def test_strict_error_is_value_error(self):
        # Mevcut çağıranlar ValueError yakalıyor; geriye uyumluluk için alt sınıf olmalı
        self.assertTrue(issubclass(StrictJSONError, ValueError))


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL 3.5+ gerekli")
class VerifierStrictJSONTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="qa-strict-")
        cls.private, cls.public = write_keys(cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def variant(self, name, old, new):
        raw = (FIXTURE_DIR / name).read_bytes()
        self.assertEqual(raw.count(old), 1, "fixture anchor must be unique")
        out = Path(self.tmp.name) / f"{self.id()}.json"
        out.write_bytes(raw.replace(old, new))
        return out

    def test_duplicate_policy_key_rejected_by_dual_verifier(self):
        # json.loads bu belgede son değeri (dual-v1) alır; başka bir parser ilkini okuyabilir
        bundle = self.variant("v014-dual.bundle.json", b'"policy":"dual-v1"', b'"policy":"classical-v1","policy":"dual-v1"')
        self.assertEqual(json.loads(bundle.read_bytes())["manifest"]["policy"], "dual-v1")
        with self.assertRaises(StrictJSONError):
            verify_v014(bundle, self.public, "dual-v1")

    def test_duplicate_signature_key_rejected(self):
        bundle = self.variant("v014-dual.bundle.json", b'"signatures":{', b'"signatures":{"Ed25519":"AA==",')
        with self.assertRaises(StrictJSONError):
            verify_v014(bundle, self.public, "dual-v1")

    def test_duplicate_key_rejected_by_legacy_verifier(self):
        bundle = self.variant("v013-classical.bundle.json", b'"signature_algorithm":"Ed25519"', b'"signature_algorithm":"Ed25519","signature_algorithm":"Ed25519"')
        with self.assertRaises(StrictJSONError):
            verify_v013(bundle, self.public["Ed25519"])

    def test_nan_in_manifest_rejected(self):
        bundle = self.variant("v014-dual.bundle.json", b'"report_bytes":', b'"report_bytes":NaN,"x":')
        with self.assertRaises(StrictJSONError):
            verify_v014(bundle, self.public, "dual-v1")

    def test_registry_with_duplicate_key_rejected(self):
        path = Path(self.tmp.name) / "registry.json"
        path.write_text('{"schema":"qa-key-registry-1","policy":"dual-v1","policy":"classical-v1","keys":{},"events":[]}')
        with self.assertRaises(StrictJSONError):
            Registry(path).load()


if __name__ == "__main__":
    unittest.main()
