"""Ephemeral key rotation and policy migration experiment."""
import tempfile,json
from pathlib import Path
from key_lifecycle import Registry
from evidence_bundle import crypto

DUAL=frozenset({"dual-v1"})

def drill(report,env):
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp); r=Registry(d/"registry.json"); rows=[]
        def key(name,alg):
            p=d/(name+".pem"); pub=d/(name+".pub")
            crypto(["genpkey","-algorithm",alg,"-out",str(p)])
            pub.write_bytes(crypto(["pkey","-in",str(p),"-pubout"]))
            kid=r.register(alg,pub); return p,kid
        ed,e=key("ed","Ed25519"); pq,p=key("pq","ML-DSA-65"); pq2,p2=key("pq2","ML-DSA-65")
        r.activate(e); r.activate(p)
        def sign(name,keys):
            f=d/name; r.sign(report,env,keys,f); return f
        def check(name,f,policy="dual-v1"):
            r.verify(f,accepted_policies=frozenset({policy})); rows.append({"test":name,"passed":True})
        def reject(name,fn):
            try: fn()
            # Yalnızca beklenen doğrulama/durum hataları sayılır; KeyError gibi programlama hataları testi geçirmez
            except ValueError: rows.append({"test":name,"passed":True})
            else: raise RuntimeError(name)
        old=sign("old",{"Ed25519":ed,"ML-DSA-65":pq}); check("baseline",old)
        r.activate(p2); new=sign("new",{"Ed25519":ed,"ML-DSA-65":pq2}); check("rotation",new); check("historical",old)
        reject("retired signing",lambda:sign("retired",{"Ed25519":ed,"ML-DSA-65":pq}))
        r.set_policy("pq-v1"); only=sign("pqonly",{"ML-DSA-65":pq2}); check("pq migration",only,"pq-v1")
        reject("policy downgrade",lambda:r.verify(only,accepted_policies=DUAL))
        r.set_policy("dual-v1"); r.activate(p); rollback=sign("rollback",{"Ed25519":ed,"ML-DSA-65":pq}); check("rollback",rollback)
        r.revoke(p,"simulated compromise"); reject("revoked history",lambda:r.verify(old,accepted_policies=DUAL)); reject("revoked activation",lambda:r.activate(p))
        r.activate(p2); check("unaffected history",new)
        return {"version":"0.15.0","tests":rows,"events":r.load()["events"],"passed":all(x["passed"] for x in rows),"scope":"ephemeral keys only"}
if __name__=="__main__":
    import sys
    print(json.dumps(drill(*sys.argv[1:]),indent=2))
