"""DSSE dual signatures over typed evidence; trusted keys supplied out of band."""
import base64
import tempfile
from pathlib import Path
from evidence_bundle import (canonical, crypto, public_der, spki_identity,
    reject_test_key, require_fields, b64field, openssl_verify, replay, read_key_file)
from evidence_errors import SchemaError, SignerError
from strict_json import strict_loads

TYPE = "application/vnd.quantumagility.wire-report.v1+json"
CAPTURE_TYPE = "application/vnd.quantumagility.capture.v1+json"
CBOM_TYPE = "application/vnd.quantumagility.cbom.v1+json"
ALGS = ("Ed25519", "ML-DSA-65")
LIMIT = 5 * 1024 * 1024

def pae(payload_type, payload):
    t = payload_type.encode("utf-8")
    return b"DSSEv1 %d " % len(t) + t + b" %d " % len(payload) + payload

def encode(raw):
    return base64.b64encode(raw).decode("ascii")

def _sign(report, keys, payload_type):
    if set(keys) != set(ALGS):
        raise SignerError("both private keys required")
    raw = canonical(report)
    if len(raw) > LIMIT:
        raise SchemaError("payload too large")
    payload = strict_loads(raw)
    if payload_type == CBOM_TYPE:
        _check_cbom(payload)
    else:
        replay(payload if payload_type == TYPE else payload["report"])
    signatures = []
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        msg = d / "message"
        msg.write_bytes(pae(payload_type, raw))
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
    return {"payloadType": payload_type, "payload": encode(raw), "signatures": signatures}

def sign_report(report, keys):
    return _sign(report, keys, TYPE)

def capture_and_sign(collector, keys):
    from datetime import datetime, timezone
    started = datetime.now(timezone.utc).isoformat()
    report = collector()
    completed = datetime.now(timezone.utc).isoformat()
    return _sign({"schema": "qa-capture-1", "started": started,
                  "completed": completed, "report": report}, keys, CAPTURE_TYPE)

def _verify(envelope, keys, allowed_types):
    if set(keys) != set(ALGS):
        raise SignerError("both trusted public keys required")
    doc = require_fields(envelope, {"payloadType": str, "payload": str, "signatures": list}, "DSSE", exact=True)
    if doc["payloadType"] not in allowed_types or len(doc["signatures"]) != 2 or len(doc["payload"]) > 4*((LIMIT+2)//3):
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
        openssl_verify(der, alg, pae(doc["payloadType"], raw), signatures[fingerprint])
    return strict_loads(raw)

def verify_report(envelope, keys, *, require_capture=False):
    payload = _verify(envelope, keys, (CAPTURE_TYPE,) if require_capture else (TYPE, CAPTURE_TYPE))
    doc = envelope
    capture = doc["payloadType"] == CAPTURE_TYPE
    if capture:
        from datetime import datetime
        require_fields(payload, {"schema": str, "started": str, "completed": str, "report": dict}, "capture", exact=True)
        start, end = (datetime.fromisoformat(payload[k]) for k in ("started", "completed"))
        if payload["schema"] != "qa-capture-1" or start.utcoffset() is None or end.utcoffset() is None or end < start:
            raise SchemaError("invalid capture metadata")
    return {"verified": True, "algorithms": list(ALGS), "capture_claim": capture,
            "wire_replay": replay(payload["report"] if capture else payload),
            "scope": "signature and wire replay; not trusted capture time or operator identity"}


def _check_cbom(payload):
    from .cbom import inventory
    require_fields(payload, {"report":dict,"inventory":dict}, "signed CBOM", exact=True)
    if canonical(inventory(payload["report"])) != canonical(payload["inventory"]):
        raise SchemaError("CBOM does not match source report")

def sign_cbom(report, keys):
    from .cbom import inventory
    return _sign({"report":report,"inventory":inventory(report)}, keys, CBOM_TYPE)

def verify_cbom(envelope, keys):
    payload = _verify(envelope, keys, (CBOM_TYPE,))
    _check_cbom(payload)
    return {"verified":True,"algorithms":list(ALGS),"inventory":payload["inventory"],
            "scope":"signature and inventory derivation verified; original scan authenticity not independently verified"}
