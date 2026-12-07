"""DSSE dual signatures over typed evidence; trusted keys supplied out of band."""
import base64
import tempfile
from pathlib import Path
from evidence_bundle import (canonical, crypto, public_der, spki_identity,
    reject_test_key, require_fields, b64field, openssl_verify, replay, read_key_file)
from evidence_errors import SchemaError, SignerError
from strict_json import strict_loads

TYPE = "application/vnd.quantumagility.wire-report.v1+json"
ALGS = ("Ed25519", "ML-DSA-65")
LIMIT = 5 * 1024 * 1024

def pae(payload_type, payload):
    t = payload_type.encode("utf-8")
    return b"DSSEv1 %d " % len(t) + t + b" %d " % len(payload) + payload

def encode(raw):
    return base64.b64encode(raw).decode("ascii")

def sign_report(report, keys):
    if set(keys) != set(ALGS):
        raise SignerError("both private keys required")
    raw = canonical(report)
    if len(raw) > LIMIT:
        raise SchemaError("payload too large")
    replay(strict_loads(raw))
    signatures = []
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        msg = d / "message"
        msg.write_bytes(pae(TYPE, raw))
        for alg in ALGS:
            key = d / "key"
            key.touch(mode=0o600)
            key.write_bytes(read_key_file(keys[alg]))
            der = public_der(key, True)
            fingerprint = spki_identity(der, alg)
            reject_test_key(fingerprint, False)
            sig = crypto(["pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-in", str(msg)])
            openssl_verify(der, alg, msg.read_bytes(), sig)
            signatures.append({"keyid": fingerprint, "sig": encode(sig)})
    return {"payloadType": TYPE, "payload": encode(raw), "signatures": signatures}

def verify_report(envelope, keys):
    if set(keys) != set(ALGS):
        raise SignerError("both trusted public keys required")
    doc = require_fields(envelope, {"payloadType": str, "payload": str, "signatures": list}, "DSSE", exact=True)
    if doc["payloadType"] != TYPE or len(doc["signatures"]) != 2 or len(doc["payload"]) > 4*((LIMIT+2)//3):
        raise SchemaError("unexpected DSSE type or size")
    raw = b64field(doc["payload"], "payload")
    if len(raw) > LIMIT:
        raise SchemaError("payload too large")
    signatures = {}
    for item in doc["signatures"]:
        row = require_fields(item, {"keyid": str, "sig": str}, "signature", exact=True)
        if row["keyid"] in signatures or len(row["sig"]) > 4500:
            raise SchemaError("duplicate signer or oversized signature")
        signatures[row["keyid"]] = b64field(row["sig"], "signature")
    for alg in ALGS:
        der = public_der(keys[alg])
        fingerprint = spki_identity(der, alg)
        reject_test_key(fingerprint, False)
        if fingerprint not in signatures:
            raise SignerError("missing trusted signature")
        openssl_verify(der, alg, pae(TYPE, raw), signatures[fingerprint])
    return {"verified": True, "algorithms": list(ALGS), "wire_replay": replay(strict_loads(raw)),
            "scope": "signature and wire replay; not trusted capture time or operator identity"}
