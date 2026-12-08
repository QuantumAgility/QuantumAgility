"""Offline readiness policy evaluation; never grants network authorization."""
import hashlib
from assessment import assess
from evidence_bundle import canonical

def validate_policy(policy):
    if not isinstance(policy,dict) or set(policy)!={"schema","required","minimum_coverage","minimum_score"} or policy["schema"]!="qa-readiness-policy-1":
        raise ValueError("invalid policy schema")
    required=policy["required"]
    if not isinstance(required,list) or not required or any(not isinstance(x,str) for x in required) or len(set(required))!=len(required):
        raise ValueError("invalid required criteria")
    for key in ("minimum_coverage","minimum_score"):
        if type(policy[key]) is not int or not 0<=policy[key]<=100:
            raise ValueError("invalid threshold")
    if not set(required)<= {"hybrid_availability","default_hybrid","pq_signature","symmetric_strength","identity_trust"}:
        raise ValueError("unknown criterion")

def evaluate(report, policy):
    validate_policy(policy)
    required=policy["required"]
    result=assess(report)
    readiness=result["quantum_readiness"]
    criteria={c["name"]:c for c in readiness["criteria"]}
    if not set(required)<=criteria.keys():
        raise ValueError("unknown criterion")
    checks=[]
    for name in required:
        c=criteria[name]
        checks.append({"criterion":name,"status":{0:"FAIL",1:"PASS",None:"INCONCLUSIVE"}[c["value"]],"evidence":c["evidence"]})
    low,high=readiness["possible_score_range"]
    threshold=policy["minimum_score"]
    checks.append({"criterion":"minimum_score","status":"PASS" if low>=threshold else "FAIL" if high<threshold else "INCONCLUSIVE","range":[low,high]})
    checks.append({"criterion":"minimum_coverage","status":"PASS" if readiness["coverage_percent"]>=policy["minimum_coverage"] else "INCONCLUSIVE","observed":readiness["coverage_percent"]})
    statuses={c["status"] for c in checks}
    verdict="FAIL" if "FAIL" in statuses else "INCONCLUSIVE" if "INCONCLUSIVE" in statuses else "PASS"
    return {"schema":"qa-readiness-decision-1","verdict":verdict,"policy_sha256":hashlib.sha256(canonical(policy)).hexdigest(),"report_sha256":hashlib.sha256(canonical(report)).hexdigest(),"checks":checks,"assessment":result,"scope":"unsigned observational policy decision; not certification or scan authorization"}
