"""Sentetik ve deterministik evidence regression fixture üreticisi.

Bu dosyadaki anahtarlar kamuya açık etiketlerden türetilir; YALNIZCA test içindir ve
hiçbir verifier yapılandırmasında güvenilir anahtar olarak kullanılmamalıdır.
Üretilen bundle'lar gerçek altyapı, IP, hostname veya rapor verisi içermez.

Kullanım (repo kökünden, OpenSSL >= 3.5 gerekir):
    python -m tests.fixtures.make_evidence_fixtures            # fixture'ları yeniden yazar
    python -m tests.fixtures.make_evidence_fixtures --check    # commit'lenmiş dosyalarla bayt karşılaştırması
"""
import argparse
import base64
import hashlib
import json
import sys
import tempfile
from pathlib import Path

from evidence_bundle import canonical, crypto, sha
from pq_signing import identity
from wire_verify import classify, parse, GROUPS, LIMIT

FIXTURE_DIR = Path(__file__).resolve().parent / "evidence"
CREATED = "2026-01-01T00:00:00+00:00"
ENVIRONMENT = {"scope": "synthetic regression fixture", "openssl": "not recorded", "network": "none"}
X25519, HYBRID = 0x001D, 0x11EC
# Sentetik key_share uzunlukları RFC 10024 / RFC 7748 boyutlarıyla uyumlu tutulur
CLIENT_SHARE = {X25519: 32, HYBRID: 1216}
SERVER_SHARE = {X25519: 32, HYBRID: 1120}
# Ed25519 PKCS#8 DER öneki (RFC 8410); ardından 32 baytlık seed gelir
ED25519_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")


def label_bytes(label, n=32):
    # Etiketten deterministik bayt üretir; kriptografik gizlilik amaçlanmaz
    out = b""
    counter = 0
    while len(out) < n:
        out += hashlib.sha256(f"{label}/{counter}".encode()).digest()
        counter += 1
    return out[:n]


def vec(body, n):
    return len(body).to_bytes(n, "big") + body


def ext(kind, body):
    return kind.to_bytes(2, "big") + vec(body, 2)


def record(kind, body):
    return bytes([kind]) + b"\x03\x03" + vec(body, 2)


def client_stream(group, label):
    share = label_bytes(label + "/share", CLIENT_SHARE[group])
    extensions = (
        ext(43, vec(b"\x03\x04", 1))
        + ext(10, vec(group.to_bytes(2, "big"), 2))
        + ext(51, vec(group.to_bytes(2, "big") + vec(share, 2), 2))
    )
    body = b"\x03\x03" + label_bytes(label + "/random") + vec(b"", 1) + vec(b"\x13\x01", 2) + vec(b"\x00", 1) + vec(extensions, 2)
    return record(22, b"\x01" + vec(body, 3))


def server_stream(group, label):
    if group is None:
        # handshake_failure (fatal, 40): sunucu istenen grubu desteklemiyor
        return record(21, b"\x02\x28")
    share = label_bytes(label + "/share", SERVER_SHARE[group])
    extensions = ext(43, b"\x03\x04") + ext(51, group.to_bytes(2, "big") + vec(share, 2))
    body = b"\x03\x03" + label_bytes(label + "/random") + vec(b"", 1) + b"\x13\x01\x00" + vec(extensions, 2)
    return record(22, b"\x02" + vec(body, 3))


def expected_parse(group, server, accepted):
    # Parser çıktısı bağımsız olarak elle tanımlanır; böylece parser regresyonu da yakalanır
    if not server:
        return {"hellos": [{"hrr": False, "supported_groups": [group], "key_shares": [group]}], "alerts": []}
    if not accepted:
        return {"hellos": [], "alerts": [[2, 40]]}
    return {"hellos": [{"hrr": False, "selected_version": 0x0304, "selected_group": group}], "alerts": []}


# validation_lab.CASES ile birebir aynı beklentiler: (fixture, grup, sunucu kabul eder mi)
ROWS = (
    ("classical-only", X25519, True),
    ("classical-only", HYBRID, False),
    ("hybrid-only", X25519, False),
    ("hybrid-only", HYBRID, True),
    ("mixed", X25519, True),
    ("mixed", HYBRID, True),
)


def wire_side(group, accepted, label, server):
    data = server_stream(group if accepted else None, label) if server else client_stream(group, label)
    if len(data) > LIMIT:
        raise ValueError("fixture exceeds capture limit")
    parsed = parse(data, server)
    if parsed != expected_parse(group, server, accepted):
        raise AssertionError(f"parser drift for {label}: {parsed}")
    return {"sha256": sha(data), "base64": base64.b64encode(data).decode(), **parsed}


def synthetic_report():
    cases = []
    for fixture, group, accepted in ROWS:
        row = {"fixture": fixture, "group": GROUPS[group], "expected": accepted, "synthetic": True}
        statuses = []
        for source in ("wire_openssl", "wire_go"):
            label = f"qa-fixture/{fixture}/{GROUPS[group]}/{source}"
            evidence = {"capture_error": None, "complete": True}
            for side in ("client", "server"):
                evidence[side] = wire_side(group, accepted, f"{label}/{side}", side == "server")
            row[source] = evidence
            statuses.append(classify(evidence, group, accepted))
        row["wire_status"] = statuses
        cases.append(row)
    counts = {"PASS": 0, "FAIL": 0, "INCONCLUSIVE": 0}
    for row in cases:
        for status in row["wire_status"]:
            counts[status] += 1
    return {
        "version": "0.12.0",
        "timestamp": CREATED,
        "synthetic": True,
        "counts": counts,
        "cases": cases,
        "limitations": ["Synthetic hand-built Hello records; not captured from a live handshake."],
    }


def write_keys(tmp):
    """Test anahtarlarını geçici dizine yazar; private key'ler asla repoya girmez."""
    tmp = Path(tmp)
    der = tmp / "ed25519.der"
    der.write_bytes(ED25519_PKCS8_PREFIX + label_bytes("qa-fixture/ed25519/v1"))
    ed_private = tmp / "ed25519.pem"
    ed_private.write_bytes(crypto(["pkey", "-inform", "DER", "-in", str(der)]))
    pq_private = tmp / "mldsa65.pem"
    pq_seed = label_bytes("qa-fixture/ml-dsa-65/v1").hex()
    crypto(["genpkey", "-algorithm", "ML-DSA-65", "-pkeyopt", f"hexseed:{pq_seed}", "-out", str(pq_private)])
    private = {"Ed25519": ed_private, "ML-DSA-65": pq_private}
    public = {}
    for alg, path in private.items():
        pub = tmp / f"{path.stem}.pub"
        pub.write_bytes(crypto(["pkey", "-in", str(path), "-pubout"]))
        public[alg] = pub
    return private, public


def sign(message, key, alg, tmp):
    msg = Path(tmp) / "message"
    msg.write_bytes(message)
    # ML-DSA varsayılan olarak hedged (rastgele) imzalar; fixture için deterministik mod seçilir
    options = ["-pkeyopt", "deterministic:1"] if alg == "ML-DSA-65" else []
    return crypto(["pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-in", str(msg), *options])


def bundle_v013(raw, private, tmp):
    # evidence_bundle.export ile aynı yapı; yalnızca zaman damgası sabit
    pub = crypto(["pkey", "-in", str(private["Ed25519"]), "-pubout", "-outform", "DER"])
    manifest = {
        "schema": "qa-wire-bundle-1",
        "created": CREATED,
        "report_sha256": sha(raw),
        "report_bytes": len(raw),
        "signer_sha256": sha(pub),
        "environment": ENVIRONMENT,
        "provenance": "synthetic_fixture",
        "signature_algorithm": "Ed25519",
    }
    signature = sign(canonical(manifest), private["Ed25519"], "Ed25519", tmp)
    return {"manifest": manifest, "report": base64.b64encode(raw).decode(), "signature": base64.b64encode(signature).decode()}


def bundle_v014(raw, private, tmp, policy="dual-v1"):
    # pq_signing.export ile aynı yapı; zaman damgası sabit, ML-DSA deterministik
    algorithms = {"dual-v1": ("Ed25519", "ML-DSA-65"), "pq-v1": ("ML-DSA-65",), "classical-v1": ("Ed25519",)}[policy]
    manifest = {
        "schema": "qa-wire-bundle-2",
        "policy": policy,
        "created": CREATED,
        "report_sha256": sha(raw),
        "report_bytes": len(raw),
        "environment": ENVIRONMENT,
        "provenance": "synthetic_fixture",
        "signers": {a: identity(private[a], a, True) for a in algorithms},
    }
    message = canonical(manifest)
    signatures = {a: base64.b64encode(sign(message, private[a], a, tmp)).decode() for a in algorithms}
    return {"manifest": manifest, "report": base64.b64encode(raw).decode(), "signatures": signatures}


def build():
    """Tüm fixture dosyalarını {ad: bayt} olarak döndürür."""
    raw = canonical(synthetic_report())
    with tempfile.TemporaryDirectory(prefix="qa-fixture-") as tmp:
        private, _ = write_keys(tmp)
        return {
            "wire-report-synthetic.json": raw,
            "v013-classical.bundle.json": canonical(bundle_v013(raw, private, tmp)),
            "v014-dual.bundle.json": canonical(bundle_v014(raw, private, tmp, "dual-v1")),
            "v014-classical.bundle.json": canonical(bundle_v014(raw, private, tmp, "classical-v1")),
            "v014-pq.bundle.json": canonical(bundle_v014(raw, private, tmp, "pq-v1")),
        }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    files = build()
    if args.check:
        drift = [name for name, data in files.items() if (FIXTURE_DIR / name).read_bytes() != data]
        print(json.dumps({"reproducible": not drift, "drift": drift}))
        sys.exit(1 if drift else 0)
    FIXTURE_DIR.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (FIXTURE_DIR / name).write_bytes(data)
        print(name, sha(data))


if __name__ == "__main__":
    main()
