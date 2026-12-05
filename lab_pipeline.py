import json,tempfile,sys
from pathlib import Path
from evidence_bundle import crypto
from strict_json import strict_loads
from pq_signing import export,verify
from key_lifecycle_drill import drill
from wire_validation import validate as wire
from validation_lab import validate as validation
from cross_validation import validate as cross
from fire_drill import drill as fire

def run(mode):
    if mode=="validation": return validation()
    if mode=="cross": return cross()
    if mode=="wire": return wire()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp); r=d/"wire.json"; e=d/"env.json"
        report=wire(); r.write_text(json.dumps(report)); e.write_text(json.dumps({"openssl":crypto(["version"]).decode().strip(),"scope":"ephemeral lab"}))
        if mode=="keys": return drill(r,e)
        keys={}; pubs={}
        for alg in ("Ed25519","ML-DSA-65"):
            p=d/(alg+".pem"); q=d/(alg+".pub")
            crypto(["genpkey","-algorithm",alg,"-out",str(p)])
            q.write_bytes(crypto(["pkey","-in",str(p),"-pubout"]))
            keys[alg]=p; pubs[alg]=q
        bundle=d/"bundle.json"; export(r,e,keys,bundle)
        result={"wire":report,"verification":verify(bundle,pubs,accepted_policies=frozenset({"dual-v1"})),"bundle":strict_loads(bundle.read_text()),"public_keys":{a:p.read_text() for a,p in pubs.items()},"scope":"ephemeral lab keys; not operator identity"}
        if mode=="full": result.update(validation=validation(),cross=cross(),fire=fire(),lifecycle=drill(r,e))
        return result
if __name__=="__main__": print(json.dumps(run(sys.argv[1])))
