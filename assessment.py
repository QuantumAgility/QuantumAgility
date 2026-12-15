"""Experimental evidence-based endpoint assessment, not certification."""
import argparse, json, re
from pathlib import Path
from quantumagility.exceptions import SchemaError

VERSION="0.3.0"
SUPPORTED_SCANNER_VERSIONS={"0.2.0", "0.2.1"}  # tolerate minor evolution
HYBRID={"X25519MLKEM768","X448MLKEM1024","SecP256r1MLKEM768","SecP384r1MLKEM1024","sntrup761x25519-sha512@openssh.com","sntrup761x25519-sha512","mlkem768x25519-sha256"}

def criterion(name,weight,value,evidence):
    return dict(name=name,weight=weight,value=value,evidence=evidence)

def score(items):
    measured=sum(i["weight"] for i in items if i["value"] is not None)
    earned=sum(i["weight"]*i["value"] for i in items if i["value"] is not None)
    total=sum(i["weight"] for i in items)
    return {"score_on_measured":round(100*earned/measured,1) if measured else None,
            "coverage_percent":round(100*measured/total,1),
            "possible_score_range":[round(100*earned/total,1),round(100*(earned+total-measured)/total,1)],
            "criteria":items}

def assess(report):
    scanner_version = report.get("version")
    if scanner_version not in SUPPORTED_SCANNER_VERSIONS:
        raise SchemaError(f"Unsupported scanner report version: {scanner_version!r}. Supported: {sorted(SUPPORTED_SCANNER_VERSIONS)}")
    r=report["result"]; mode=report["mode"]
    if mode=="tls":
        base=r["baseline"]; group=base.get("negotiated_group"); out=base["evidence"]["output"]
        hybrid=r["verified_hybrid_groups"]; classic=r["verified_classical_groups"]
        sig=re.search(r"Signature type: (.+)",out)
        sig=sig.group(1) if sig else None
        cipher=re.search(r"Ciphersuite: (.+)",out); cipher=cipher.group(1) if cipher else None
        available=1 if hybrid else None
        default= int(group in HYBRID) if base["established"] and group else None
        trust=int(r["certificate"]["trust_verified"]) if base["established"] else None
        alt=len(set(hybrid+classic))
        inventory={"default_kex":group,"signature":sig,"cipher":cipher,"verified_groups":hybrid+classic}
    elif mode=="ssh":
        group=r.get("negotiated_kex"); complete=r.get("host_key_verified",False)
        available=1 if r["status"]=="hybrid_verified" else None
        default=int(group in HYBRID) if complete and group else None
        sig=r.get("host_key_algorithm"); cipher=None
        trust=1 if complete else None
        alt=None
        inventory={"default_kex":group,"signature":sig,"cipher":cipher,"offered_groups":r.get("server_offered_kex",[])}
    else: raise ValueError("Only TLS and SSH reports supported")
    classical_sig=bool(sig and re.search(r"rsa|ecdsa|ed25519|ed448|dss",sig,re.I))
    sig_value=0 if classical_sig else None
    cipher_value=1 if cipher in ("TLS_AES_256_GCM_SHA384","TLS_CHACHA20_POLY1305_SHA256") else None
    readiness=score([criterion("hybrid_availability",30,available,"Completed hybrid exchange; unsuccessful probes alone are inconclusive"),
        criterion("default_hybrid",30,default,group),criterion("pq_signature",20,sig_value,sig),
        criterion("symmetric_strength",10,cipher_value,cipher),criterion("identity_trust",10,trust,"Separate trust check")])
    agility=score([criterion("verified_alternatives",20,1 if alt is not None and alt>=2 else None,alt),
        criterion("configuration_control",25,None,"Requires configuration evidence"),
        criterion("library_replaceability",15,None,"Requires dependency inspection"),
        criterion("central_policy",15,None,"Requires policy evidence"),
        criterion("compatibility_tests",10,None,"Requires controlled migration tests"),
        criterion("dependency_mapping",10,None,"Requires inventory of dependencies"),
        criterion("rollback",5,None,"Requires measured rollback drill")])
    advice=[]
    if default==0: advice.append("Evaluate hybrid default key exchange in staging.")
    if available is None: advice.append("Investigate unverified hybrid support; do not infer universal absence.")
    if sig_value==0: advice.append("Inventory classical authentication signatures and plan PQ migration.")
    if trust==0: advice.append("Investigate certificate trust, validity and hostname before migration.")
    advice.append("Collect configuration and controlled change/rollback evidence before rating agility.")
    return {"assessment_version":VERSION,"target":report["target"],"mode":mode,"source_timestamp":report["timestamp"],"inventory":inventory,"quantum_readiness":readiness,"crypto_agility":agility,"recommendations":advice,"scope":"Endpoint observations only; experimental rubric, not certification"}

def main():
    p=argparse.ArgumentParser(); p.add_argument("report",type=Path); a=p.parse_args()
    from strict_json import strict_loads
    print(json.dumps(assess(strict_loads(a.report.read_bytes())),indent=2))
if __name__=="__main__": main()
