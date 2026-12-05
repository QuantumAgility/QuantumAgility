"""Versioned dual-signature evidence, offline verification, explicit trusted keys."""
import argparse, base64, json, os, tempfile, time
from pathlib import Path
from datetime import datetime, timezone
from evidence_bundle import sha, canonical, read, crypto, replay, ALGORITHMS, spki_identity, public_der, require_fields, b64field, check_report, openssl_verify, reject_test_key, TIMING_NOTE
from evidence_errors import SchemaError, PolicyError, SignerError
from strict_json import strict_loads

POLICIES={"dual-v1":("Ed25519","ML-DSA-65"),"pq-v1":("ML-DSA-65",),"classical-v1":("Ed25519",)}
def identity(path,alg,private=False):
    return spki_identity(public_der(path,private),alg)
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
            metrics[a]={"signature_bytes":len(data),"subprocess_wall_ms":round((time.perf_counter()-start)*1000,3)}
    fd=os.open(output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as f: f.write(canonical({"manifest":m,"report":base64.b64encode(raw).decode(),"signatures":signatures}))
    return metrics
MANIFEST_V2={"schema":str,"policy":str,"signers":dict,"report_sha256":str,"report_bytes":int}
def validate_accepted(accepted_policies):
    """Doğrulayıcının kabul ettiği politika kümesini doğrular; bundle bu kümeyi etkileyemez."""
    # set/list/str kabul edilmez: str üzerinde iterasyon harf harf politika üretir
    if not isinstance(accepted_policies,frozenset): raise TypeError("accepted_policies must be a frozenset")
    if not accepted_policies: raise PolicyError("accepted_policies must not be empty")
    unknown=[p for p in accepted_policies if not isinstance(p,str) or p not in POLICIES]
    if unknown: raise PolicyError("unknown policy in accepted_policies")
    return accepted_policies
def verify(bundle,keys,*,accepted_policies,allow_test_keys=False):
    """qa-wire-bundle-2 doğrulaması.

    accepted_policies: doğrulayıcının güven yapılandırmasından gelen, boş olmayan frozenset.
    Bundle'daki policy bu kümede değilse reddedilir; bundle kendi kabul politikasını seçemez.
    keys: {algoritma: güvenilir public key yolu}; bundle'ın politikası için gereken her anahtar bulunmalı.
    """
    validate_accepted(accepted_policies)
    if not isinstance(keys,dict): raise TypeError("keys must be a dict of trusted public keys")
    b=require_fields(strict_loads(read(bundle)),{"manifest":dict,"report":str,"signatures":dict},"bundle",exact=True)
    m=require_fields(b["manifest"],MANIFEST_V2,"manifest")
    if m["schema"]!="qa-wire-bundle-2": raise SchemaError("schema")
    policy=m["policy"]
    if policy not in POLICIES: raise PolicyError("unknown bundle policy")
    if policy not in accepted_policies: raise PolicyError("bundle policy not accepted by verifier")
    algs=POLICIES[policy]
    if set(m["signers"])!=set(algs) or set(b["signatures"])!=set(algs): raise PolicyError("signature set does not match policy")
    missing=[a for a in algs if a not in keys]
    if missing: raise SignerError("missing trusted key: "+", ".join(missing))
    raw=b64field(b["report"],"report"); check_report(raw,m)
    metrics={}
    for a in algs:
        fingerprint=identity(keys[a],a)
        if fingerprint!=m["signers"][a]: raise SignerError("untrusted signer")
        reject_test_key(fingerprint,allow_test_keys)
        data=b64field(b["signatures"][a],f"signatures.{a}")
        elapsed=openssl_verify(keys[a],canonical(m),data)
        metrics[a]={"verified":True,"signature_bytes":len(data),"subprocess_wall_ms":elapsed}
    return {"format":"qa-wire-bundle-2","legacy":False,"policy":policy,"accepted_policies":sorted(accepted_policies),"signatures":metrics,"timing_note":TIMING_NOTE,"wire_replay":replay(strict_loads(raw))}
def main():
    p=argparse.ArgumentParser(); p.add_argument("mode",choices=["export","verify"]); p.add_argument("bundle"); p.add_argument("--policy",choices=POLICIES,default="dual-v1",help="signing policy (export only)")
    # Kabul edilecek politikalar doğrulayıcıdan gelir; varsayılan yalnızca dual-v1
    p.add_argument("--accept",action="append",choices=POLICIES,help="accepted policy for verify; repeatable; default dual-v1")
    p.add_argument("--ed"); p.add_argument("--pq"); p.add_argument("--report"); p.add_argument("--environment")
    a=p.parse_args(); keys={k:v for k,v in (("Ed25519",a.ed),("ML-DSA-65",a.pq)) if v}
    if a.mode=="export": result=export(a.report,a.environment,keys,a.bundle,a.policy)
    else: result=verify(a.bundle,keys,accepted_policies=frozenset(a.accept or ["dual-v1"]))
    print(json.dumps(result,indent=2))
if __name__=="__main__": main()
