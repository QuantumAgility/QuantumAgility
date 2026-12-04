import unittest
from assessment import assess, criterion, score

def report(mode):
    if mode == "tls":
        result = {
            "baseline": {"established": True, "negotiated_group": "X25519",
                         "evidence": {"output": "Ciphersuite: TLS_AES_256_GCM_SHA384\nSignature type: rsa_pss_rsae_sha256"}},
            "verified_hybrid_groups": [],
            "verified_classical_groups": ["X25519", "P-256"],
            "certificate": {"trust_verified": False},
        }
    elif mode == "ssh":
        result = {"negotiated_kex": "sntrup761x25519-sha512@openssh.com",
                  "host_key_verified": True, "status": "hybrid_verified",
                  "host_key_algorithm": "ssh-ed25519", "server_offered_kex": []}
    else:
        result = {
            "baseline": {"established": True, "negotiated_group": "X25519MLKEM768",
                         "evidence": {"output": "Ciphersuite: TLS_AES_256_GCM_SHA384\nSignature type: rsa_pss_rsae_sha256"}},
            "verified_hybrid_groups": ["X25519MLKEM768"], "verified_classical_groups": [],
            "certificate": {"trust_verified": False},
        }
    return {"version": "0.2.0", "mode": mode if mode != "lab" else "tls",
            "target": "localhost", "timestamp": "2026-12-04T00:00:00+00:00", "result": result}

class AssessmentTests(unittest.TestCase):
    def test_unknown(self):
        r = score([criterion("x", 100, None, "")])
        self.assertIsNone(r["score_on_measured"])
        self.assertEqual(r["possible_score_range"], [0, 100])

    def test_partial(self):
        r = score([criterion("x", 20, 1, ""), criterion("y", 80, None, "")])
        self.assertEqual(r["coverage_percent"], 20)
        self.assertEqual(r["possible_score_range"], [20, 100])

    def test_tls(self):
        r = assess(report("tls"))
        self.assertEqual(r["quantum_readiness"]["possible_score_range"], [10, 40])

    def test_ssh(self):
        r = assess(report("ssh"))
        self.assertEqual(r["crypto_agility"]["coverage_percent"], 0)

    def test_lab(self):
        r = assess(report("lab"))
        self.assertEqual(r["quantum_readiness"]["coverage_percent"], 100)
