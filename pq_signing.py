"""Versioned dual-signature evidence, offline verification, explicit trusted keys."""
import argparse, base64, json, os, tempfile, time
from pathlib import Path
from datetime import datetime, timezone
from evidence_bundle import sha, canonical, read, crypto, replay
from strict_json import strict_loads

ALGORITHMS={"Ed25519":bytes.fromhex("300506032b6570"),"ML-DSA-65":bytes.fromhex("300b0609608648016503040312")}
POLICIES={"dual-v1":("Ed25519","ML-DSA-65"),"pq-v1":("ML-DSA-65",),"classical-v1":("Ed25519",)}
def public_der(path,private=False):
    return crypto(["pkey",*([] if private else ["-pubin"]),"-in",str(path),"-pubout","-outform","DER"])
def identity(path,alg,private=False):
    der=public_der(path,private)
    # SPKI outer sequence followed immediately by exact AlgorithmIdentifier.
    offset=2
    if der[0]!=48: raise ValueError("SPKI")
    if der[1]&128: offset+=der[1]&127
    if not der[offset:].startswith(ALGORITHMS[alg]): raise ValueError("wrong key algorithm")
    return sha(der)
def export(report,environment,keys,output,policy="dual-v1"):
    algs=POLICIES[policy]
    if set(keys)!=set(algs): raise ValueError("key set")
    raw=read(report); replay(strict_loads(raw))
    m={"schema":"qa-wire-bundle-2","policy":policy,"created":datetime.now(timezone.utc).isoformat(),"report_sha256":sha(raw),"report_bytes":len(raw),"environment":strict_loads(read(environment)),"provenance":"retrospective_export","signers":{a:identity(keys[a],a,True) for a in algs}}
    signatures={}; metrics={}
    with tempfile.TemporaryDirectory() as tmp:
        msg=Path(tmp)/"manifest"; sig=Path(tmp)/"signature"; msg.write_bytes(canonical(m))
        for a in algs:
            start=time.perf_counter()
            crypto(["pkeyutl","-sign","-rawin","-inkey",str(keys[a]),"-in",str(msg),"-out",str(sig)])
            data=sig.read_bytes(); signatures[a]=base64.b64encode(data).decode()
            metrics[a]={"signature_bytes":len(data),"sign_ms":round((time.perf_counter()-start)*1000,3)}
    fd=os.open(output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as f: f.write(canonical({"manifest":m,"report":base64.b64encode(raw).decode(),"signatures":signatures}))
    return metrics
def verify(bundle,keys,required_policy="dual-v1"):
    b=strict_loads(read(bundle)); m=b["manifest"]; algs=POLICIES[required_policy]
    if m["schema"]!="qa-wire-bundle-2" or m["policy"]!=required_policy: raise ValueError("policy mismatch")
    if any(set(x)!=set(algs) for x in (keys,m["signers"],b["signatures"])): raise ValueError("signature set")
    raw=base64.b64decode(b["report"],validate=True)
    if len(raw)!=m["report_bytes"] or sha(raw)!=m["report_sha256"]: raise ValueError("report integrity")
    metrics={}
    with tempfile.TemporaryDirectory() as tmp:
        msg=Path(tmp)/"manifest"; sig=Path(tmp)/"signature"; msg.write_bytes(canonical(m))
        for a in algs:
            if identity(keys[a],a)!=m["signers"][a]: raise ValueError("untrusted signer")
            data=base64.b64decode(b["signatures"][a],validate=True); sig.write_bytes(data)
            start=time.perf_counter()
            crypto(["pkeyutl","-verify","-rawin","-pubin","-inkey",str(keys[a]),"-in",str(msg),"-sigfile",str(sig)])
            metrics[a]={"verified":True,"signature_bytes":len(data),"verify_ms":round((time.perf_counter()-start)*1000,3)}
    return {"policy":required_policy,"signatures":metrics,"wire_replay":replay(strict_loads(raw))}
def main():
    p=argparse.ArgumentParser(); p.add_argument("mode",choices=["export","verify"]); p.add_argument("bundle"); p.add_argument("--policy",choices=POLICIES,default="dual-v1"); p.add_argument("--ed"); p.add_argument("--pq"); p.add_argument("--report"); p.add_argument("--environment")
    a=p.parse_args(); keys={k:v for k,v in (("Ed25519",a.ed),("ML-DSA-65",a.pq)) if v}
    print(json.dumps(export(a.report,a.environment,keys,a.bundle,a.policy) if a.mode=="export" else verify(a.bundle,keys,a.policy),indent=2))
if __name__=="__main__": main()
