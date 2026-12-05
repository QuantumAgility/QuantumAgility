"""Local operator-trusted registry. Retired keys verify history; revoked keys never verify."""
import json, os, tempfile, base64, fcntl
from pathlib import Path
from datetime import datetime, timezone
from contextlib import contextmanager
from pq_signing import identity, public_der, POLICIES, export, verify, validate_accepted, verify_document, bundle_policy
from evidence_bundle import canonical, read, crypto, sha, reject_test_key, spki_identity
from strict_json import strict_loads
from evidence_errors import SchemaError, PolicyError, SignerError

def now(): return datetime.now(timezone.utc).isoformat()
class Registry:
    def __init__(self,path):
        self.path=Path(path)
    @contextmanager
    def edit(self):
        self.path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        with open(str(self.path)+".lock","a") as lock:
            os.chmod(lock.name,0o600); fcntl.flock(lock,fcntl.LOCK_EX)
            state=self.load()
            yield state
            fd,tmp=tempfile.mkstemp(dir=self.path.parent)
            try:
                with os.fdopen(fd,"wb") as f: f.write(canonical(state)); f.flush(); os.fsync(f.fileno())
                os.replace(tmp,self.path)
            finally:
                if os.path.exists(tmp): os.unlink(tmp)
    def load(self):
        return strict_loads(read(self.path)) if self.path.exists() else {"schema":"qa-key-registry-1","policy":"dual-v1","keys":{},"events":[]}
    def register(self,alg,public,*,allow_test_keys=False):
        # Dosya bir kez okunur; kimlik ve kayda yazılan DER aynı baytlardır
        der=public_der(public); kid=spki_identity(der,alg)
        # Kamuya açık test anahtarları güven kaydına giremez
        reject_test_key(kid,allow_test_keys)
        with self.edit() as s:
            if kid in s["keys"]: raise ValueError("duplicate key")
            s["keys"][kid]={"algorithm":alg,"public_der":base64.b64encode(der).decode(),"status":"staged","created":now()}
            s["events"].append({"action":"register","key":kid,"at":now()})
        return kid
    def activate(self,kid):
        with self.edit() as s:
            k=s["keys"][kid]
            if k["status"] not in ("staged","retired"): raise ValueError("cannot activate")
            for old,v in s["keys"].items():
                if v["algorithm"]==k["algorithm"] and v["status"]=="active":
                    v["status"]="retired"; s["events"].append({"action":"retire","key":old,"at":now()})
            k["status"]="active"; s["events"].append({"action":"activate","key":kid,"at":now()})
    def revoke(self,kid,reason):
        if not reason.strip(): raise ValueError("reason required")
        with self.edit() as s:
            s["keys"][kid]["status"]="revoked"
            s["events"].append({"action":"revoke","key":kid,"reason":reason,"at":now()})
    def set_policy(self,policy):
        if policy not in POLICIES: raise ValueError("policy")
        with self.edit() as s:
            for a in POLICIES[policy]:
                if sum(k["algorithm"]==a and k["status"]=="active" for k in s["keys"].values())!=1: raise ValueError("missing active key")
            s["policy"]=policy; s["events"].append({"action":"policy","policy":policy,"at":now()})
    def sign(self,report,environment,keys,output):
        s=self.load(); policy=s["policy"]
        for a in POLICIES[policy]:
            kid=identity(keys[a],a,True); k=s["keys"][kid]
            if k["status"]!="active" or k["algorithm"]!=a: raise ValueError("not active")
        return export(report,environment,keys,output,policy)
    def verify(self,bundle,*,accepted_policies,allow_test_keys=False):
        """Kayıttaki active/retired anahtarlarla doğrular; kabul edilen politikalar çağıranın sorumluluğundadır."""
        validate_accepted(accepted_policies)
        s=self.load(); data=read(bundle)
        # Tip kontrolleri: kök, manifest ve policy beklenmeyen tipte ise kontrollü hata üretilir
        policy=bundle_policy(strict_loads(data))
        if policy not in accepted_policies: raise PolicyError("bundle policy not accepted by verifier")
        def resolve(alg,kid):
            k=s["keys"].get(kid) if isinstance(kid,str) else None
            # Kayıtta olmayan anahtar KeyError değil, güvenilmeyen imzacı olarak raporlanır
            if not isinstance(k,dict): raise SignerError("signer not in registry")
            if k.get("algorithm")!=alg or k.get("status") not in ("active","retired"): raise SignerError("untrusted key status")
            try: der=base64.b64decode(k["public_der"],validate=True)
            except (KeyError,TypeError,ValueError) as exc: raise SignerError("corrupt registry key") from exc
            if sha(der)!=kid: raise SignerError("registry key mismatch")
            return der
        # Bundle baytları bir kez okunur ve hem anahtar seçimi hem doğrulama için kullanılır
        return verify_document(data,set(POLICIES[policy]),resolve,accepted_policies=accepted_policies,allow_test_keys=allow_test_keys)
