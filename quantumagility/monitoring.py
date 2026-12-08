"""Compare ordered observations without initiating network activity."""
from datetime import datetime
from .fleet_cbom import compare
from .readiness_policy import evaluate

def monitor(previous, current, policy):
    def timestamp(report):
        value=datetime.fromisoformat(report["timestamp"])
        if value.utcoffset() is None:
            raise ValueError("timezone required")
        return value
    if timestamp(current)<=timestamp(previous):
        raise ValueError("observations must be strictly chronological")
    if previous.get("result",{}).get("sni") != current.get("result",{}).get("sni"):
        raise ValueError("SNI context mismatch")
    drift=compare(previous,current)
    old,new=(evaluate(r,policy) for r in (previous,current))
    events=[]
    for field,kind in (("added","algorithm_observed"),("no_longer_observed","algorithm_not_observed"),("changed","observation_changed")):
        for asset in drift[field]:
            events.append({"kind":kind,"detail":asset})
    if drift["identity_changed"]:
        events.append({"kind":"identity_observation_changed"})
    if old["verdict"]!=new["verdict"]:
        events.append({"kind":"policy_transition","before":old["verdict"],"after":new["verdict"]})
    if new["verdict"]!="PASS":
        events.append({"kind":"policy_not_satisfied","verdict":new["verdict"]})
    a,b=(x["assessment"]["quantum_readiness"] for x in (old,new))
    if a["possible_score_range"]!=b["possible_score_range"] or a["coverage_percent"]!=b["coverage_percent"]:
        events.append({"kind":"readiness_changed","before_range":a["possible_score_range"],"after_range":b["possible_score_range"],"before_coverage":a["coverage_percent"],"after_coverage":b["coverage_percent"]})
    return {"schema":"qa-monitoring-1","previous_sha256":old["report_sha256"],"current_sha256":new["report_sha256"],"policy_sha256":new["policy_sha256"],"verdict":new["verdict"],"events":events,"scope":"offline observations; no trusted timestamps or delivery guarantee"}
