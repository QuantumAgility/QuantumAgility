"""Deterministic bounded mutation regression; no network or external targets."""
import base64
import json
import random
import unittest
from pathlib import Path
from unittest.mock import patch
from strict_json import strict_loads
from wire_verify import parse
from quantumagility.dsse import verify_report, TYPE

def mutations(raw, count, seed):
    rng = random.Random(seed)
    for _ in range(count):
        data = bytearray(raw)
        for _ in range(rng.randint(1, 8)):
            pos = rng.randrange(len(data)+1)
            if pos == len(data) or rng.randrange(3) == 0:
                data[pos:pos] = bytes([rng.randrange(256)])
            elif rng.randrange(2):
                del data[pos]
            else:
                data[pos] ^= 1 << rng.randrange(8)
        yield bytes(data)

class MutationTests(unittest.TestCase):
    def test_json_mutations(self):
        for raw in mutations(b'{"a":[1,true,null],"b":"hello"}', 2000, 31):
            try:
                obj = strict_loads(raw)
            except ValueError:
                continue
            self.assertEqual(strict_loads(json.dumps(obj, allow_nan=False)), obj)

    def test_wire_mutations(self):
        report = strict_loads(Path("tests/fixtures/evidence/wire-report-synthetic.json").read_bytes())
        for side in ("client", "server"):
            seed = base64.b64decode(report["cases"][0]["wire_openssl"][side]["base64"])
            for raw in mutations(seed, 1500, 42):
                try:
                    result = parse(raw, side == "server")
                except ValueError:
                    continue
                self.assertEqual(set(result), {"hellos", "alerts"})
                self.assertIsInstance(result["hellos"], list)

    def test_envelope_mutations(self):
        seed = json.dumps({"payloadType": TYPE, "payload":"e30=", "signatures":[{"keyid":"a","sig":"AA=="},{"keyid":"b","sig":"AA=="}]}).encode()
        with patch("quantumagility.dsse.public_der", side_effect=ValueError("untrusted key")):
            for raw in mutations(seed, 2000, 57):
                try:
                    verify_report(strict_loads(raw), {"Ed25519":"unused","ML-DSA-65":"unused"})
                except ValueError:
                    continue
                self.fail("untrusted mutated envelope accepted")
