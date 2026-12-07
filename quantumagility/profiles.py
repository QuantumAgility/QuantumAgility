"""Offline evidence profiles. Unknown measurements never become a pass."""
from assessment import assess

PROFILES = {
    "hybrid-default": ("hybrid_availability", "default_hybrid"),
    "identity-trust": ("identity_trust",),
    "pq-readiness": ("hybrid_availability", "default_hybrid", "pq_signature", "identity_trust"),
}

def evaluate(report, profile):
    if profile not in PROFILES:
        raise ValueError("unknown profile")
    result = assess(report)
    criteria = {c["name"]: c for c in result["quantum_readiness"]["criteria"]}
    checks = []
    for name in PROFILES[profile]:
        item = criteria[name]
        value = item["value"]
        checks.append({"criterion": name, "status": "PASS" if value == 1 else "FAIL" if value == 0 else "INCONCLUSIVE",
                       "evidence": item["evidence"]})
    statuses = {c["status"] for c in checks}
    return {"profile": profile, "checks": checks, "status": "FAIL" if "FAIL" in statuses else "INCONCLUSIVE" if "INCONCLUSIVE" in statuses else "PASS",
            "scope": "observational assessment, not certification"}
