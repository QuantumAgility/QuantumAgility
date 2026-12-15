"""Evidence-linked endpoint crypto inventory, not a complete dependency SBOM."""
import hashlib
import json
from evidence_bundle import canonical
from assessment import assess, HYBRID

def inventory(report):
    assessment = assess(report)
    mode = report["mode"]
    r = report["result"]
    items = {}
    def add(kind, name, observation):
        if name is None:
            return
        if not isinstance(name, str) or not name or len(name) > 256:
            raise ValueError("invalid algorithm identifier")
        key = (kind, name)
        items.setdefault(key, set()).add(observation)
    inv = assessment["inventory"]
    if mode == "tls":
        for name in r["verified_hybrid_groups"] + r["verified_classical_groups"]:
            add("key-exchange", name, "verified-probe")
        if r["baseline"]["established"] is True:
            add("key-exchange", inv["default_kex"], "negotiated")
            add("handshake-signature", inv["signature"], "observed")
            add("cipher-suite", inv["cipher"], "observed")
        identity = {"type":"certificate", "trust_verified":r["certificate"]["trust_verified"] is True,
                    "details_status":"not-normalized"}
    else:
        for name in inv["offered_groups"]:
            add("key-exchange", name, "offered")
        trusted = r["host_key_verified"] is True
        add("key-exchange", inv["default_kex"], "host-key-verified" if trusted else "selected-unverified")
        add("host-key-algorithm", inv["signature"], "host-key-verified" if trusted else "selected-unverified")
        identity = {"type":"ssh-host-key", "trust_verified":trusted}
    assets = []
    for (kind,name), observations in sorted(items.items()):
        assets.append({"id":hashlib.sha256(canonical([kind,name])).hexdigest(),
                       "kind":kind,"algorithm":name,"observations":sorted(observations),
                       "hybrid_kex":name in HYBRID if kind == "key-exchange" else None})
    return {"schema":"qa-cbom-1","source_sha256":hashlib.sha256(canonical(report)).hexdigest(),
            "endpoint":{"target":report["target"],"protocol":mode,"port":report.get("port"),"sni":r.get("sni") if mode=="tls" else None,"observed_at":report["timestamp"]},
            "cryptographic_assets":assets,"identity":identity,
            "coverage":{"endpoint_algorithms":"observed-only","software_dependencies":"not-assessed","private_keys":"not-collected","certificate_chain":"not-assessed"},
            "scope":"Unsigned inventory derived from supplied report; source authenticity not verified"}

def risk(asset):
    """Conservative algorithm classification, not an endpoint risk verdict."""
    name = asset["algorithm"].lower()
    kind = asset["kind"]
    if kind == "key-exchange" and asset["hybrid_kex"] is True:
        return "hybrid-pqc"
    if kind in ("key-exchange", "handshake-signature", "host-key-algorithm"):
        if any(x in name for x in ("rsa", "ecdsa", "ed25519", "ed448", "x25519", "curve25519", "diffie-hellman", "ecdh")) or name in ("p-256","p-384","p-521","x448"):
            return "classical-public-key"
    return "unclassified"

def _bom_ref(kind: str, name: str) -> str:
    """Stable, human-readable bom-ref suitable for reconciliation."""
    safe = "".join(c if c.isalnum() or c in "-_." else "-" for c in name.lower())
    return f"crypto/{kind}/{safe}"

def _observation_evidence(report: dict, asset: dict) -> dict:
    """Explicit observation evidence for downstream reconciliation."""
    mode = report["mode"]
    result = report["result"]
    return {
        "timestamp": report.get("timestamp"),
        "probe_version": report.get("version") or report.get("scanner_version") or "unknown",
        "target": report.get("target"),
        "protocol": mode,
        "port": report.get("port"),
        "sni": result.get("sni") if mode == "tls" else None,
        "observations": asset.get("observations", []),
        "negotiation_success": (
            result.get("baseline", {}).get("established") is True
            if mode == "tls"
            else result.get("host_key_verified") is True
        ),
        "source": "quantumagility-observed",
    }

def cyclonedx(report):
    """CycloneDX 1.6+ projection of observed TLS/SSH evidence.

    Emits cryptographic-asset components with stable bom-refs, richer
    cryptoProperties where possible, and explicit observation evidence.
    Schema validation remains the caller's responsibility.
    """
    cbom = inventory(report)
    components = []

    for asset in cbom["cryptographic_assets"]:
        kind = asset["kind"]
        name = asset["algorithm"]
        bom_ref = _bom_ref(kind, name)

        # Base cryptoProperties
        crypto_props = {"assetType": "algorithm"}
        algo_props = {}

        # Light enrichment for common cases (extend as needed)
        lower = name.lower()
        if kind == "key-exchange":
            if "ml-kem" in lower or "kyber" in lower:
                algo_props["primitive"] = "kem"
                if "768" in lower:
                    algo_props["parameterSetIdentifier"] = "768"
                    algo_props["nistQuantumSecurityLevel"] = 3
            elif "x25519" in lower or "curve25519" in lower:
                algo_props["primitive"] = "key-agree"
            elif any(x in lower for x in ("p-256", "p-384", "p-521", "secp")):
                algo_props["primitive"] = "key-agree"
        elif kind in ("handshake-signature", "host-key-algorithm"):
            if "ml-dsa" in lower or "dilithium" in lower:
                algo_props["primitive"] = "signature"
            elif any(x in lower for x in ("rsa", "ecdsa", "ed25519", "ed448")):
                algo_props["primitive"] = "signature"

        if algo_props:
            crypto_props["algorithmProperties"] = algo_props

        # Observation evidence as a structured property (JSON string)
        evidence = _observation_evidence(report, asset)
        properties = [
            {"name": "quantumagility:kind", "value": kind},
            {"name": "quantumagility:observations", "value": ",".join(asset.get("observations", []))},
            {"name": "quantumagility:risk-class", "value": risk(asset)},
            {"name": "quantumagility:observation-evidence", "value": json.dumps(evidence, separators=(",", ":"))},
            {"name": "quantumagility:source-sha256", "value": cbom["source_sha256"]},
        ]

        components.append({
            "type": "cryptographic-asset",
            "bom-ref": bom_ref,
            "name": name,
            "cryptoProperties": crypto_props,
            "properties": properties,
        })

    # Optional: emit identity (certificate / host key) as a related component
    identity = cbom.get("identity") or {}
    if identity.get("type") == "certificate" and identity.get("trust_verified") is not None:
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": "crypto/certificate/observed",
            "name": "observed-certificate",
            "cryptoProperties": {"assetType": "certificate"},
            "properties": [
                {"name": "quantumagility:trust-verified", "value": str(identity["trust_verified"]).lower()},
                {"name": "quantumagility:observation-evidence", "value": json.dumps(
                    _observation_evidence(report, {"observations": ["certificate"]}), separators=(",", ":")
                )},
            ],
        })

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": report.get("timestamp"),
            "properties": [
                {"name": "quantumagility:source-sha256", "value": cbom["source_sha256"]},
                {"name": "quantumagility:scope", "value": cbom["scope"]},
                {"name": "quantumagility:endpoint-target", "value": str(report.get("target"))},
                {"name": "quantumagility:endpoint-protocol", "value": report.get("mode")},
                {"name": "quantumagility:dependency-coverage", "value": "not-assessed"},
                {"name": "quantumagility:observation-only", "value": "true"},
            ],
        },
        "components": components,
    }

def certificate_inventory(pem):
    """Parse supplied public certificates only; no trust or chain validation."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, ed25519, ed448
    if not isinstance(pem, bytes) or len(pem) > 1024*1024:
        raise ValueError("invalid certificate input size")
    certs = x509.load_pem_x509_certificates(pem)
    if len(certs) > 64:
        raise ValueError("too many certificates")
    rows = []
    for cert in certs:
        key = cert.public_key()
        algorithm = next((name for cls,name in ((rsa.RSAPublicKey,"RSA"),(ec.EllipticCurvePublicKey,"EC"),(dsa.DSAPublicKey,"DSA"),(ed25519.Ed25519PublicKey,"Ed25519"),(ed448.Ed448PublicKey,"Ed448")) if isinstance(key,cls)), "unclassified")
        der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        rows.append({"certificate_sha256":cert.fingerprint(hashes.SHA256()).hex(),
                     "spki_sha256":hashlib.sha256(der).hexdigest(),
                     "public_key_algorithm":algorithm,"key_bits":getattr(key,"key_size",None),
                     "curve":key.curve.name if isinstance(key,ec.EllipticCurvePublicKey) else None,
                     "signature_oid":cert.signature_algorithm_oid.dotted_string,
                     "not_before":cert.not_valid_before_utc.isoformat(),
                     "not_after":cert.not_valid_after_utc.isoformat(),
                     "subject":cert.subject.rfc4514_string(),"issuer":cert.issuer.rfc4514_string()})
    return {"schema":"qa-certificate-inventory-1","certificates":rows,
            "chain_trust":"not-assessed","scope":"supplied public certificates; endpoint association not verified"}
