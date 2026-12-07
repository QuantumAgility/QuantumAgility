"""Evidence-linked endpoint crypto inventory, not a complete dependency SBOM."""
import hashlib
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
            "endpoint":{"target":report["target"],"protocol":mode,"port":report.get("port"),"observed_at":report["timestamp"]},
            "cryptographic_assets":assets,"identity":identity,
            "coverage":{"endpoint_algorithms":"observed-only","software_dependencies":"not-assessed","private_keys":"not-collected","certificate_chain":"not-assessed"},
            "scope":"Unsigned inventory derived from supplied report; source authenticity not verified"}
